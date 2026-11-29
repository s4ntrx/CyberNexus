using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using CyberNexus.Shared;
using Microsoft.Extensions.Options;

namespace CyberNexus.Server.Services;

public sealed class DiscoveryService(IOptions<DiscoveryOptions> options, IConfiguration config, ILogger<DiscoveryService> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        if (!options.Value.Enabled)
        {
            log.LogInformation("LAN discovery is disabled (Discovery:Enabled = false)");
            return;
        }

        var port = options.Value.UdpPort;
        UdpClient udp;
        try { udp = new UdpClient(new IPEndPoint(IPAddress.Any, port)); }
        catch (SocketException ex)
        {
            log.LogError("LAN discovery could not bind UDP {Port}: {Reason}", port, ex.Message);
            return;
        }
        using var socket = udp;
        log.LogInformation("LAN discovery listening on UDP {Port}, advertising HTTP port {HttpPort}", port, HttpPort());

        while (!stop.IsCancellationRequested)
        {
            try
            {
                var packet = await udp.ReceiveAsync(stop);
                if (packet.Buffer.Length > DiscoveryProtocol.MaxPacketBytes) continue;
                if (!DiscoveryProtocol.TryParseRequest(Encoding.UTF8.GetString(packet.Buffer), out var nonce)) continue;

                var reply = DiscoveryProtocol.BuildReply(HttpPort(), Environment.MachineName, config["Agents:Token"] ?? "", nonce);
                var bytes = Encoding.UTF8.GetBytes(reply);
                await udp.SendAsync(bytes, bytes.Length, packet.RemoteEndPoint);
                log.LogInformation("Answered discovery request from {Sender}", packet.RemoteEndPoint.Address);
            }
            catch (OperationCanceledException) { break; }
            catch (SocketException ex)
            {
                log.LogWarning("Discovery socket error: {Reason}", ex.Message);
                await Task.Delay(TimeSpan.FromSeconds(1), stop);
            }
        }
    }

    private int HttpPort()
    {
        var match = Regex.Match(config["Urls"] ?? "", @":(\d{1,5})(?:/|;|$)");
        return match.Success && int.TryParse(match.Groups[1].Value, out var port) ? port : 5080;
    }
}
