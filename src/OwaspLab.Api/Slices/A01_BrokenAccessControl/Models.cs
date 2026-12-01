using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Authorization;

namespace OwaspLab.Api.Slices.A01_BrokenAccessControl;

/// <summary>Resource-based authorization requirement: same tenant AND (owner OR tenant admin).</summary>
public sealed class InvoiceAccessRequirement : IAuthorizationRequirement;

public sealed class InvoiceAccessHandler : AuthorizationHandler<InvoiceAccessRequirement, Common.Invoice>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, InvoiceAccessRequirement requirement, Common.Invoice resource)
    {
        var tenant = context.User.Tenant();
        var isOwner = string.Equals(resource.OwnerUsername, context.User.Username(), StringComparison.Ordinal);

        if (string.Equals(resource.TenantId, tenant, StringComparison.Ordinal) && (isOwner || context.User.IsInRole("Admin")))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

/// <summary>SSRF defences: scheme + allowlist + DNS resolution checks, re-validated at connect time to defeat DNS rebinding.</summary>
public static class SsrfGuard
{
    public static async Task<(bool Allowed, string Reason)> ValidateAsync(string? url, IReadOnlyCollection<string> allowedHosts, CancellationToken ct)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return (false, "The url must be an absolute URI.");
        }

        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            return (false, "Only https URLs are allowed.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return (false, "Credentials in the URL are not allowed.");
        }

        if (allowedHosts.Count > 0 && !allowedHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase))
        {
            return (false, "The host is not on the allowlist.");
        }

        IPAddress[] addresses;
        try
        {
            addresses = IPAddress.TryParse(uri.IdnHost, out var literal)
                ? [literal]
                : await Dns.GetHostAddressesAsync(uri.IdnHost, ct);
        }
        catch (SocketException)
        {
            return (false, "The host could not be resolved.");
        }

        if (addresses.Length == 0 || addresses.Any(a => !IsPublicAddress(a)))
        {
            return (false, "The URL resolves to a loopback, link-local, private or otherwise non-public address.");
        }

        return (true, "");
    }

    public static bool IsPublicAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        var bytes = address.GetAddressBytes();

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return !(bytes[0] == 0                                          // 0.0.0.0/8
                || bytes[0] == 10                                           // 10.0.0.0/8
                || (bytes[0] == 100 && bytes[1] is >= 64 and <= 127)        // 100.64.0.0/10 CGNAT
                || (bytes[0] == 169 && bytes[1] == 254)                     // 169.254.0.0/16 link-local / cloud metadata
                || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31)         // 172.16.0.0/12
                || (bytes[0] == 192 && bytes[1] == 168)                     // 192.168.0.0/16
                || bytes[0] >= 224);                                        // multicast / reserved
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return !(address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast
                || (bytes[0] & 0xFE) == 0xFC);                              // fc00::/7 unique local
        }

        return false;
    }

    /// <summary>HttpClient that never follows redirects and refuses to connect to non-public addresses.</summary>
    public static HttpClient CreateSafeClient() => new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        ConnectTimeout = TimeSpan.FromSeconds(5),
        ConnectCallback = async (context, ct) =>
        {
            var resolved = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct);
            var safe = resolved.Where(IsPublicAddress).ToArray();
            if (safe.Length == 0)
            {
                throw new HttpRequestException("Blocked: destination is not a public address.");
            }

            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(safe, context.DnsEndPoint.Port, ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    })
    {
        Timeout = TimeSpan.FromSeconds(10)
    };
}
