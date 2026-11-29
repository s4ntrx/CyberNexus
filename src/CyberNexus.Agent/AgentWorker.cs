using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using CyberNexus.Shared;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.Extensions.Options;

namespace CyberNexus.Agent;

public sealed class AgentWorker(
    IOptions<AgentOptions> options,
    IOptions<DiscoveryOptions> discoveryOptions,
    ServerDiscovery discovery,
    OsControl os,
    ILogger<AgentWorker> log) : BackgroundService
{
    private readonly AgentOptions config = options.Value;
    private readonly DiscoveryOptions discoveryConfig = discoveryOptions.Value;
    private HubConnection? hub;
    private Uri? serverUrl;
    private volatile int failures;
    private int discoveryRounds;
    private DateTime nextDiscoveryAt = DateTime.MinValue;
    private volatile bool locked = true;
    private volatile string[] blockedApps = [];
    private string macAddress = "";
    private string ipAddress = "";

    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        if (Uri.TryCreate(config.ServerUrl, UriKind.Absolute, out var configured)) serverUrl = configured;
        else if (!string.IsNullOrWhiteSpace(config.ServerUrl))
            throw new InvalidOperationException("Agent:ServerUrl is not a valid URL. Fix it, or leave it empty to use LAN discovery.");
        else if (!discoveryConfig.Enabled)
            throw new InvalidOperationException("Agent:ServerUrl is empty and Discovery:Enabled is false. Set one of them.");
        else log.LogInformation("Agent:ServerUrl is empty, the server will be found by LAN discovery");

        var (detectedMac, detectedIp) = DetectIdentity();
        macAddress = string.IsNullOrWhiteSpace(config.MacAddress) ? detectedMac : MacAddress.Normalize(config.MacAddress);
        ipAddress = detectedIp;
        log.LogInformation("Agent identity: MAC {Mac}, IP {Ip}", macAddress, ipAddress);

        _ = Task.Run(() => EnforceAsync(stop), stop);

        while (!stop.IsCancellationRequested)
        {
            try { await StepAsync(stop); }
            catch (Exception ex) when (!stop.IsCancellationRequested)
            {
                failures++;
                log.LogWarning("Server not reachable ({Failures} in a row): {Reason}", failures, ex.Message);
            }
            await Task.Delay(TimeSpan.FromSeconds(5), stop);
        }
    }

    private async Task StepAsync(CancellationToken stop)
    {
        if (hub?.State == HubConnectionState.Connected)
        {
            await hub.InvokeAsync("Heartbeat", new Heartbeat((int)(Environment.TickCount64 / 60_000), OpenWindowTitles()), stop);
            failures = 0;
            return;
        }
        if (hub?.State is HubConnectionState.Connecting or HubConnectionState.Reconnecting) return;

        var discoveryDue = discoveryConfig.Enabled
            && (serverUrl is null || failures >= discoveryConfig.FailuresBeforeDiscovery)
            && DateTime.UtcNow >= nextDiscoveryAt;
        if (discoveryDue) await DiscoverAsync(stop);
        if (serverUrl is null) return;

        var previous = hub;
        hub = BuildHub(serverUrl);
        if (previous is not null) await previous.DisposeAsync();

        log.LogInformation("Connecting to {Url}", serverUrl);
        await hub.StartAsync(stop);
        if (await RegisterAsync()) failures = 0; else failures++;
    }

    private async Task DiscoverAsync(CancellationToken stop)
    {
        log.LogInformation("Looking for the admin server on the LAN (round {Round})", discoveryRounds + 1);
        var found = await discovery.FindAsync(stop);
        if (found is null)
        {
            discoveryRounds++;
            var wait = TimeSpan.FromSeconds(Math.Min(60, 5 * Math.Pow(2, discoveryRounds - 1)));
            nextDiscoveryAt = DateTime.UtcNow + wait;
            log.LogWarning("No verified server found. Next discovery in {Seconds} s", wait.TotalSeconds);
            return;
        }
        discoveryRounds = 0;
        failures = 0;
        if (found != serverUrl) log.LogInformation("Server address is now {Url}", found);
        serverUrl = found;
    }

    private HubConnection BuildHub(Uri url)
    {
        var maxRetries = discoveryConfig.Enabled ? Math.Max(1, discoveryConfig.FailuresBeforeDiscovery) : int.MaxValue;
        var connection = new HubConnectionBuilder()
            .WithUrl(new Uri(url, "/hubs/agent"))
            .WithAutomaticReconnect(new RetryEveryFiveSeconds(maxRetries))
            .Build();
        connection.On<CommandRequest>("Execute", command => { _ = Task.Run(() => HandleAsync(command)); });
        connection.Reconnected += async _ => { if (!await RegisterAsync()) failures++; };
        connection.Closed += _ =>
        {
            if (ReferenceEquals(hub, connection)) failures = Math.Max(failures, discoveryConfig.FailuresBeforeDiscovery);
            return Task.CompletedTask;
        };
        return connection;
    }

    private async Task<bool> RegisterAsync()
    {
        var hello = new AgentHello(macAddress, Environment.MachineName, RuntimeInformation.OSDescription, ipAddress, config.Token);
        var result = await hub!.InvokeAsync<RegistrationResult>("Register", hello);
        if (result.Accepted)
        {
            log.LogInformation("Registered with the admin server as {Name}", result.Message);
            return true;
        }
        log.LogError("Server refused this computer: {Reason}", result.Message);
        await hub.StopAsync();
        return false;
    }

    private async Task EnforceAsync(CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                if (locked) await os.TryLockAsync();
                var apps = blockedApps;
                if (apps.Length > 0) os.KillBlockedApps(apps);
                await Task.Delay(TimeSpan.FromSeconds(3), stop);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { log.LogWarning("Enforcement error: {Reason}", ex.Message); }
        }
    }

    private async Task HandleAsync(CommandRequest request)
    {
        CommandResult result;
        try
        {
            result = request.Name switch
            {
                Commands.Lock => await SetLockedAsync(true),
                Commands.Unlock => await SetLockedAsync(false),
                Commands.Restart or Commands.Shutdown => await os.PowerAsync(request.Name),
                Commands.InternetOn => await os.SetInternetAsync(true, null),
                Commands.InternetOff => await os.SetInternetAsync(false, await ResolveAdminAddressAsync()),
                Commands.ApplyRules => await ApplyRulesAsync(request.Rules),
                Commands.Install or Commands.Update => await os.PackageAsync(request.Name, request.Argument),
                _ => new CommandResult(request.Name, false, "Unknown command.")
            };
        }
        catch (Exception ex)
        {
            result = new CommandResult(request.Name, false, ex.Message);
        }

        log.LogInformation("{Command}: {Message}", result.Command, result.Message);
        var worthReporting = !result.Ok || request.Name is Commands.Restart or Commands.Shutdown or Commands.Install or Commands.Update;
        if (worthReporting && hub?.State == HubConnectionState.Connected)
        {
            try { await hub.InvokeAsync("ReportResult", result); }
            catch (Exception ex) { log.LogWarning("Could not report result: {Reason}", ex.Message); }
        }
    }

    private async Task<CommandResult> SetLockedAsync(bool shouldLock)
    {
        locked = shouldLock;
        if (!shouldLock) return new CommandResult(Commands.Unlock, true, "Unlocked.");
        var ok = await os.TryLockAsync();
        return new CommandResult(Commands.Lock, ok, ok ? "Locked." : "The operating system refused to lock the screen.");
    }

    private async Task<CommandResult> ApplyRulesAsync(RulesPayload? rules)
    {
        blockedApps = rules?.BlockedApps ?? [];
        return await os.ApplyHostsAsync(rules?.BlockedSites ?? []);
    }

    private async Task<IPAddress?> ResolveAdminAddressAsync()
    {
        var host = serverUrl?.Host ?? throw new InvalidOperationException("No server address known yet.");
        var addresses = await Dns.GetHostAddressesAsync(host);
        return addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
    }

    private static string[] OpenWindowTitles()
    {
        var titles = new List<string>();
        foreach (var process in Process.GetProcesses())
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(process.MainWindowTitle)) titles.Add(process.MainWindowTitle.Trim());
            }
            catch (Exception) { }
            finally { process.Dispose(); }
        }
        return titles.Distinct().Take(6).ToArray();
    }

    private static (string Mac, string Ip) DetectIdentity()
    {
        var nic = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                        && n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                        && n.GetPhysicalAddress().GetAddressBytes().Length == 6)
            .OrderByDescending(n => n.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork))
            .FirstOrDefault() ?? throw new InvalidOperationException("No active network adapter found.");

        var ip = nic.GetIPProperties().UnicastAddresses
            .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString() ?? "";
        return (MacAddress.Normalize(nic.GetPhysicalAddress().ToString()), ip);
    }

    private sealed class RetryEveryFiveSeconds(int maxRetries) : IRetryPolicy
    {
        public TimeSpan? NextRetryDelay(RetryContext retryContext) =>
            retryContext.PreviousRetryCount < maxRetries ? TimeSpan.FromSeconds(5) : null;
    }
}
