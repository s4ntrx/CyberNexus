using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace CyberNexus.Shared;

public sealed class DiscoveryOptions
{
    public bool Enabled { get; set; } = true;
    public int UdpPort { get; set; } = DiscoveryProtocol.DefaultUdpPort;
    public int FailuresBeforeDiscovery { get; set; } = 3;
}

/// <summary>
/// Request:  CYBERNEXUS-DISCOVER|nonce
/// Reply:    CYBERNEXUS-HERE|httpPort|hostName|HMAC-SHA256(agentToken, nonce)
/// The reply proves the server knows the token without ever sending it.
/// </summary>
public static partial class DiscoveryProtocol
{
    public const int DefaultUdpPort = 5081;
    public const int MaxPacketBytes = 256;
    public const string RequestPrefix = "CYBERNEXUS-DISCOVER";
    public const string ReplyPrefix = "CYBERNEXUS-HERE";

    [GeneratedRegex("^[0-9a-f]{16,64}$")]
    private static partial Regex NoncePattern();

    public static string BuildRequest(string nonce) => $"{RequestPrefix}|{nonce}";

    public static bool TryParseRequest(string text, out string nonce)
    {
        nonce = "";
        var parts = text.Split('|');
        if (parts.Length != 2 || parts[0] != RequestPrefix || !NoncePattern().IsMatch(parts[1])) return false;
        nonce = parts[1];
        return true;
    }

    public static string BuildReply(int httpPort, string hostName, string token, string nonce) =>
        $"{ReplyPrefix}|{httpPort}|{hostName.Replace('|', '_')}|{Proof(token, nonce)}";

    public static bool TryParseReply(string text, string token, string nonce, out int httpPort, out string hostName)
    {
        httpPort = 0;
        hostName = "";
        var parts = text.Split('|');
        if (parts.Length != 4 || parts[0] != ReplyPrefix || !int.TryParse(parts[1], out httpPort) || httpPort is < 1 or > 65535)
            return false;

        hostName = parts[2];
        var expected = Encoding.UTF8.GetBytes(Proof(token, nonce));
        var actual = Encoding.UTF8.GetBytes(parts[3]);
        return expected.Length == actual.Length && CryptographicOperations.FixedTimeEquals(expected, actual);
    }

    private static string Proof(string token, string nonce) =>
        Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(token), Encoding.UTF8.GetBytes(nonce))).ToLowerInvariant();
}
