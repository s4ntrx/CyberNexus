using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using CyberNexus.Shared;
using Microsoft.Extensions.Options;

namespace CyberNexus.Agent;

public sealed class ServerDiscovery(IOptions<AgentOptions> agent, IOptions<DiscoveryOptions> discovery, ILogger<ServerDiscovery> log)
{
    private static readonly TimeSpan ReplyWindow = TimeSpan.FromSeconds(2);

    public async Task<Uri?> FindAsync(CancellationToken stop)
    {
        var port = discovery.Value.UdpPort;
        var nonce = RandomNumberGenerator.GetHexString(32, lowercase: true);
        var request = Encoding.UTF8.GetBytes(DiscoveryProtocol.BuildRequest(nonce));

        using var udp = new UdpClient(new IPEndPoint(IPAddress.Any, 0)) { EnableBroadcast = true };
        if (OperatingSystem.IsWindows())
            udp.Client.IOControl((IOControlCode)(-1744830452), new byte[] { 0 }, null);

        foreach (var target in BroadcastTargets().Distinct())
        {
            try
            {
                await udp.SendAsync(request, request.Length, new IPEndPoint(target, port));
                log.LogInformation("Discovery request sent to {Target}:{Port}", target, port);
            }
            catch (SocketException ex)
            {
                log.LogWarning("Could not send discovery to {Target}: {Reason}", target, ex.Message);
            }
        }

        using var window = CancellationTokenSource.CreateLinkedTokenSource(stop);
        window.CancelAfter(ReplyWindow);
        try
        {
            while (true)
            {
                UdpReceiveResult packet;
                try { packet = await udp.ReceiveAsync(window.Token); }
                catch (SocketException) { continue; }

                var sender = packet.RemoteEndPoint;
                var text = Encoding.UTF8.GetString(packet.Buffer);
                if (!DiscoveryProtocol.TryParseReply(text, agent.Value.Token, nonce, out var httpPort, out var hostName))
                {
                    log.LogWarning("Ignored a reply from {Sender}: wrong format or wrong token proof (rogue device, or Agent:Token does not match the server)", sender.Address);
                    continue;
                }
                log.LogInformation("Verified reply from {Sender}: server '{Host}' on HTTP port {Port}", sender.Address, hostName, httpPort);
                return new UriBuilder(Uri.UriSchemeHttp, sender.Address.ToString(), httpPort).Uri;
            }
        }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested)
        {
            log.LogInformation("No verified reply within {Seconds} s", ReplyWindow.TotalSeconds);
            return null;
        }
    }

    private static IEnumerable<IPAddress> BroadcastTargets()
    {
        yield return IPAddress.Broadcast;
        var interfaces = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback);
        foreach (var nic in interfaces)
        {
            foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.AddressFamily != AddressFamily.InterNetwork || unicast.IPv4Mask is null) continue;
                var ip = unicast.Address.GetAddressBytes();
                var mask = unicast.IPv4Mask.GetAddressBytes();
                yield return new IPAddress(ip.Select((b, i) => (byte)(b | ~mask[i])).ToArray());
            }
        }
    }
}
