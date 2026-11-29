using System.Security.Claims;
using System.Security.Cryptography;
using CyberNexus.Server.Data;
using CyberNexus.Server.Hubs;
using CyberNexus.Server.Services;
using CyberNexus.Shared;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

var dataDir = Path.Combine(builder.Environment.ContentRootPath, "data");
Directory.CreateDirectory(dataDir);

if (string.IsNullOrWhiteSpace(builder.Configuration["Agents:Token"]))
{
    var tokenFile = Path.Combine(dataDir, "agent-token.txt");
    if (!File.Exists(tokenFile)) File.WriteAllText(tokenFile, RandomNumberGenerator.GetHexString(48, lowercase: true));
    builder.Configuration["Agents:Token"] = File.ReadAllText(tokenFile).Trim();
    Console.WriteLine($"Agent token (also saved in {tokenFile}):\n  {builder.Configuration["Agents:Token"]}");
}

builder.Services.AddDbContext<CyberNexusDb>(o => o.UseSqlite($"Data Source={Path.Combine(dataDir, "cybernexus.db")}"));
builder.Services.Configure<BillingOptions>(builder.Configuration.GetSection("Billing"));
builder.Services.Configure<DiscoveryOptions>(builder.Configuration.GetSection("Discovery"));
builder.Services.AddHostedService<DiscoveryService>();
builder.Services.AddSingleton<AgentRegistry>();
builder.Services.AddSingleton<NetworkScanner>();
builder.Services.AddScoped<Dispatcher>();
builder.Services.AddScoped<SessionService>();
builder.Services.AddSignalR();
builder.Services.AddAuthorization();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(options =>
{
    options.Cookie.Name = "cybernexus.auth";
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.ExpireTimeSpan = TimeSpan.FromHours(12);
    options.SlidingExpiration = true;
    options.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode = StatusCodes.Status401Unauthorized; return Task.CompletedTask; };
    options.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode = StatusCodes.Status403Forbidden; return Task.CompletedTask; };
});
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddFixedWindowLimiter("login", limiter =>
    {
        limiter.PermitLimit = 5;
        limiter.Window = TimeSpan.FromMinutes(1);
        limiter.QueueLimit = 0;
    });
});

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<CyberNexusDb>();
    db.Database.EnsureCreated();
    if (!db.Admins.Any())
    {
        var password = RandomNumberGenerator.GetString("abcdefghijkmnpqrstuvwxyz23456789", 14);
        db.Admins.Add(new Admin { Username = "admin", PasswordHash = PasswordHasher.Hash(password) });
        db.SaveChanges();
        Console.WriteLine($"First run: sign in as 'admin' with password '{password}'. Change it under Admins.");
    }
}

app.UseDefaultFiles();
app.UseStaticFiles();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

static IResult Fail(string message, int status = 400) => Results.Json(new { error = message }, statusCode: status);

app.MapPost("/api/login", async (LoginRequest request, CyberNexusDb db, HttpContext http) =>
{
    var admin = await db.Admins.FirstOrDefaultAsync(a => a.Username == request.Username);
    if (admin is null || !PasswordHasher.Verify(request.Password ?? "", admin.PasswordHash))
        return Fail("Wrong username or password.", 401);

    var identity = new ClaimsIdentity(
        [new Claim(ClaimTypes.Name, admin.Username), new Claim(ClaimTypes.NameIdentifier, admin.Id.ToString())],
        CookieAuthenticationDefaults.AuthenticationScheme);
    await http.SignInAsync(new ClaimsPrincipal(identity));
    return Results.Ok(new { username = admin.Username });
}).RequireRateLimiting("login");

app.MapGet("/api/me", (ClaimsPrincipal user) =>
    user.Identity?.IsAuthenticated == true ? Results.Ok(new { username = user.Identity.Name }) : Results.Unauthorized());

app.MapPost("/api/logout", async (HttpContext http) =>
{
    await http.SignOutAsync();
    return Results.NoContent();
});

var api = app.MapGroup("/api").RequireAuthorization();

api.MapGet("/floor", async (CyberNexusDb db, AgentRegistry registry, IOptions<BillingOptions> billing) =>
{
    var computers = await db.Computers.AsNoTracking().OrderBy(c => c.Name).ToListAsync();
    var open = await db.Sessions.AsNoTracking().Include(s => s.Customer).Where(s => s.EndedAt == null).ToListAsync();
    var dayStart = DateTime.Today.ToUniversalTime();
    var revenueToday = await db.Payments.Where(p => p.PaidAt >= dayStart).SumAsync(p => p.Amount);

    var rows = computers.Select(c =>
    {
        var agent = registry.Get(c.MacAddress);
        var session = open.FirstOrDefault(s => s.ComputerId == c.Id);
        return new
        {
            c.Id,
            c.Name,
            c.MacAddress,
            ip = agent?.IpAddress ?? c.LastIp,
            os = agent?.OperatingSystem ?? c.OperatingSystem,
            host = agent?.HostName ?? c.HostName,
            online = agent is not null,
            c.IsLocked,
            c.InternetAllowed,
            c.LastSeenAt,
            uptimeMinutes = agent?.UptimeMinutes,
            openWindows = agent?.OpenWindows ?? Array.Empty<string>(),
            session = session is null ? null : new { session.Id, customer = session.Customer.FullName, session.StartedAt, session.RatePerHour }
        };
    }).ToList();

    return Results.Ok(new
    {
        billing = new { ratePerHour = billing.Value.RatePerHour, minimumMinutes = billing.Value.MinimumMinutes, currency = billing.Value.Currency },
        revenueToday,
        computers = rows
    });
});

api.MapPost("/computers", async (NewComputerRequest request, CyberNexusDb db, Dispatcher dispatcher) =>
{
    var name = request.Name?.Trim();
    if (string.IsNullOrEmpty(name) || name.Length > 40) return Fail("Give the computer a name of up to 40 characters.");
    if (!MacAddress.TryNormalize(request.MacAddress, out var mac)) return Fail("That is not a valid MAC address. Use the format AA:BB:CC:DD:EE:FF.");
    if (await db.Computers.AnyAsync(c => c.MacAddress == mac)) return Fail("That MAC address is already registered.", 409);
    if (await db.Computers.AnyAsync(c => c.Name == name)) return Fail("A computer with that name already exists.", 409);

    db.Computers.Add(new Computer { Name = name, MacAddress = mac });
    await db.SaveChangesAsync();
    await dispatcher.NotifyFloorChangedAsync();
    return Results.Ok();
});

api.MapDelete("/computers/{id:int}", async (int id, CyberNexusDb db, AgentRegistry registry, Dispatcher dispatcher) =>
{
    var computer = await db.Computers.FindAsync(id);
    if (computer is null) return Fail("Computer not found.", 404);
    if (registry.Get(computer.MacAddress) is not null) return Fail("Stop the agent on this computer before removing it.", 409);
    if (await db.Sessions.AnyAsync(s => s.ComputerId == id)) return Fail("This computer has billing history and cannot be removed.", 409);

    db.Computers.Remove(computer);
    await db.SaveChangesAsync();
    await dispatcher.NotifyFloorChangedAsync();
    return Results.Ok();
});

api.MapPost("/computers/command", async (CommandBody body, CyberNexusDb db, Dispatcher dispatcher) =>
{
    if (!Commands.AdminTriggerable.Contains(body.Name)) return Fail("Unknown command.");
    var argument = body.Argument?.Trim();
    if (body.Name is Commands.Install or Commands.Update && !Validation.PackageId.IsMatch(argument ?? ""))
        return Fail("Enter a valid package ID, for example VideoLAN.VLC on Windows or vlc on Linux.");

    var computers = await db.Computers.Where(c => body.Ids.Contains(c.Id)).ToListAsync();
    var inSession = (await db.Sessions.Where(s => s.EndedAt == null).Select(s => s.ComputerId).ToListAsync()).ToHashSet();
    var persistent = body.Name is Commands.Lock or Commands.Unlock or Commands.InternetOff or Commands.InternetOn;
    int sent = 0, queued = 0;
    var skipped = new List<string>();

    foreach (var computer in computers)
    {
        if (body.Name == Commands.Lock && inSession.Contains(computer.Id))
        {
            skipped.Add($"{computer.Name}: end its session first");
            continue;
        }
        switch (body.Name)
        {
            case Commands.Lock: computer.IsLocked = true; break;
            case Commands.Unlock: computer.IsLocked = false; break;
            case Commands.InternetOff: computer.InternetAllowed = false; break;
            case Commands.InternetOn: computer.InternetAllowed = true; break;
        }
        if (await dispatcher.SendAsync(computer, new CommandRequest(body.Name, argument))) sent++;
        else if (persistent) queued++;
        else skipped.Add($"{computer.Name}: offline");
    }

    await db.SaveChangesAsync();
    await dispatcher.NotifyFloorChangedAsync();
    return Results.Ok(new { sent, queued, skipped });
});

api.MapGet("/customers", async (string? q, CyberNexusDb db) =>
{
    var query = db.Customers.AsNoTracking();
    if (!string.IsNullOrWhiteSpace(q))
        query = query.Where(c => c.FullName.Contains(q) || (c.Phone != null && c.Phone.Contains(q)));
    return await query.OrderBy(c => c.FullName).Take(200)
        .Select(c => new { c.Id, c.FullName, c.Phone, c.CreatedAt, visits = c.Sessions.Count, spent = c.Payments.Sum(p => p.Amount) })
        .ToListAsync();
});

api.MapPost("/customers", async (NewCustomerRequest request, CyberNexusDb db) =>
{
    var name = request.FullName?.Trim();
    if (string.IsNullOrEmpty(name) || name.Length > 80) return Fail("Enter the customer's name.");
    var customer = new Customer { FullName = name, Phone = request.Phone?.Trim() };
    db.Customers.Add(customer);
    await db.SaveChangesAsync();
    return Results.Ok(new { customer.Id });
});

api.MapGet("/sessions", async (string? date, CyberNexusDb db) =>
{
    var day = DateTime.TryParse(date, out var parsed) ? parsed.Date : DateTime.Today;
    var from = day.ToUniversalTime();
    var to = day.AddDays(1).ToUniversalTime();
    var rows = await db.Sessions.AsNoTracking()
        .Where(s => s.StartedAt >= from && s.StartedAt < to)
        .OrderByDescending(s => s.StartedAt)
        .Select(s => new
        {
            s.Id,
            computer = s.Computer.Name,
            customer = s.Customer.FullName,
            s.StartedAt,
            s.EndedAt,
            s.BilledMinutes,
            s.Amount,
            method = s.Payment != null ? s.Payment.Method : null,
            reference = s.Payment != null ? s.Payment.Reference : null
        }).ToListAsync();
    return Results.Ok(new { date = day.ToString("yyyy-MM-dd"), total = rows.Sum(r => r.Amount ?? 0), rows });
});

api.MapPost("/sessions/start", async (StartSessionRequest request, SessionService sessions) =>
{
    var (session, error) = await sessions.StartAsync(request);
    return error is null ? Results.Ok(new { session!.Id }) : Fail(error, 409);
});

api.MapGet("/sessions/{id:int}/preview", async (int id, SessionService sessions) =>
{
    var (session, bill) = await sessions.PreviewAsync(id);
    return session is null
        ? Fail("That session is already closed.", 404)
        : Results.Ok(new { customer = session.Customer.FullName, computer = session.Computer.Name, session.StartedAt, bill!.Minutes, bill.Amount });
});

api.MapPost("/sessions/{id:int}/end", async (int id, EndSessionRequest request, SessionService sessions) =>
{
    var (bill, error) = await sessions.EndAsync(id, request);
    return error is null ? Results.Ok(bill) : Fail(error, 409);
});

api.MapGet("/rules", async (CyberNexusDb db) =>
    await db.BlockRules.AsNoTracking().OrderBy(r => r.Kind).ThenBy(r => r.Value).ToListAsync());

api.MapPost("/rules", async (NewRuleRequest request, CyberNexusDb db, Dispatcher dispatcher) =>
{
    var value = request.Kind switch
    {
        RuleKinds.Site => Validation.NormalizeSite(request.Value),
        RuleKinds.App => Validation.NormalizeApp(request.Value),
        _ => null
    };
    if (value is null)
        return Fail(request.Kind == RuleKinds.Site ? "Enter a domain such as facebook.com." : "Enter a program name such as steam or chrome.");
    if (await db.BlockRules.AnyAsync(r => r.Kind == request.Kind && r.Value == value)) return Fail("That rule already exists.", 409);

    db.BlockRules.Add(new BlockRule { Kind = request.Kind, Value = value });
    await db.SaveChangesAsync();
    await dispatcher.BroadcastRulesAsync();
    return Results.Ok();
});

api.MapDelete("/rules/{id:int}", async (int id, CyberNexusDb db, Dispatcher dispatcher) =>
{
    var rule = await db.BlockRules.FindAsync(id);
    if (rule is null) return Fail("Rule not found.", 404);
    db.BlockRules.Remove(rule);
    await db.SaveChangesAsync();
    await dispatcher.BroadcastRulesAsync();
    return Results.Ok();
});

api.MapGet("/network/scan", async (NetworkScanner scanner, CyberNexusDb db, CancellationToken ct) =>
{
    var (hosts, note) = await scanner.ScanAsync(ct);
    var known = (await db.Computers.Select(c => c.MacAddress).ToListAsync()).ToHashSet();
    return Results.Ok(new
    {
        note,
        hosts = hosts.Select(h => new { h.IpAddress, h.MacAddress, h.HostName, registered = known.Contains(h.MacAddress) })
    });
});

api.MapGet("/admins", async (CyberNexusDb db) =>
    await db.Admins.AsNoTracking().OrderBy(a => a.Username).Select(a => new { a.Id, a.Username, a.CreatedAt }).ToListAsync());

api.MapPost("/admins", async (NewAdminRequest request, CyberNexusDb db) =>
{
    var username = request.Username?.Trim().ToLowerInvariant() ?? "";
    if (!Validation.Username.IsMatch(username)) return Fail("Usernames use 3 to 32 letters, digits, dots, dashes or underscores.");
    if ((request.Password?.Length ?? 0) < 10) return Fail("Use a password of at least 10 characters.");
    if (await db.Admins.AnyAsync(a => a.Username == username)) return Fail("That username is taken.", 409);

    db.Admins.Add(new Admin { Username = username, PasswordHash = PasswordHasher.Hash(request.Password!) });
    await db.SaveChangesAsync();
    return Results.Ok();
});

api.MapPost("/admins/password", async (ChangePasswordRequest request, CyberNexusDb db, ClaimsPrincipal user) =>
{
    var admin = await db.Admins.FindAsync(int.Parse(user.FindFirstValue(ClaimTypes.NameIdentifier)!));
    if (admin is null || !PasswordHasher.Verify(request.Current ?? "", admin.PasswordHash)) return Fail("Current password is wrong.", 400);
    if ((request.Next?.Length ?? 0) < 10) return Fail("Use a password of at least 10 characters.");
    admin.PasswordHash = PasswordHasher.Hash(request.Next!);
    await db.SaveChangesAsync();
    return Results.Ok();
});

api.MapDelete("/admins/{id:int}", async (int id, CyberNexusDb db, ClaimsPrincipal user) =>
{
    if (id.ToString() == user.FindFirstValue(ClaimTypes.NameIdentifier)) return Fail("You cannot delete the account you are signed in with.", 409);
    var admin = await db.Admins.FindAsync(id);
    if (admin is null) return Fail("Admin not found.", 404);
    db.Admins.Remove(admin);
    await db.SaveChangesAsync();
    return Results.Ok();
});

app.MapHub<AgentHub>("/hubs/agent");
app.MapHub<DashboardHub>("/hubs/dashboard");

app.Run();

public record LoginRequest(string? Username, string? Password);
public record NewComputerRequest(string? Name, string? MacAddress);
public record NewCustomerRequest(string? FullName, string? Phone);
public record NewRuleRequest(string Kind, string? Value);
public record NewAdminRequest(string? Username, string? Password);
public record ChangePasswordRequest(string? Current, string? Next);
public record CommandBody(int[] Ids, string Name, string? Argument);
