using CyberNexus.Agent;
using CyberNexus.Shared;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection("Agent"));
builder.Services.Configure<DiscoveryOptions>(builder.Configuration.GetSection("Discovery"));
builder.Services.AddSingleton<OsControl>();
builder.Services.AddSingleton<ServerDiscovery>();
builder.Services.AddHostedService<AgentWorker>();
await builder.Build().RunAsync();
