using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace OwaspLab.Api.Common;

public sealed class LabOptions
{
    public const string Section = "SecurityLab";

    /// <summary>Vulnerable endpoints are mapped only when this is true AND the environment is Development.</summary>
    public bool EnableVulnerableEndpoints { get; set; }

    public string? JwtSigningKey { get; set; }
    public string? PluginPublisherKey { get; set; }
    public string? WebhookSecret { get; set; }
    public string? AuditApiKey { get; set; }
    public string? FakeInternalSecret { get; set; }
    public string? FakeInternalApiKey { get; set; }
    public string[] SsrfAllowedHosts { get; set; } = [];
}

/// <summary>
/// Resolves lab secrets. Values come from configuration (lab-only, non-secret dev values in appsettings.Development.json);
/// anything not configured is generated as an ephemeral random key at startup, so no secret is ever hardcoded in source.
/// </summary>
public sealed class LabSecrets
{
    public LabSecrets(IOptions<LabOptions> options)
    {
        var o = options.Value;
        JwtKey = Resolve(o.JwtSigningKey);
        PluginPublisherKey = Resolve(o.PluginPublisherKey);
        WebhookSecret = Resolve(o.WebhookSecret);
        AuditApiKey = o.AuditApiKey is { Length: > 0 } k ? k : Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    }

    public byte[] JwtKey { get; }
    public byte[] PluginPublisherKey { get; }
    public byte[] WebhookSecret { get; }
    public string AuditApiKey { get; }

    private static byte[] Resolve(string? configured) =>
        string.IsNullOrWhiteSpace(configured) ? RandomNumberGenerator.GetBytes(32) : Encoding.UTF8.GetBytes(configured);
}
