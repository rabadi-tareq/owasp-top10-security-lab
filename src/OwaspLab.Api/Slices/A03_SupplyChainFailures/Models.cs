using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A03_SupplyChainFailures;

public sealed record PluginLockEntry(
    string PackageId,
    string Version,
    [property: JsonPropertyName("sha256")] string Sha256,
    string PublisherId,
    string[] AllowedSources);

public sealed record PluginLockFile(int LockVersion, PluginLockEntry[] Packages);

/// <summary>Loads and caches the pinned <c>plugins.lock.json</c> manifest.</summary>
public sealed class PluginLockfile
{
    public const string RelativePath = "Slices/A03_SupplyChainFailures/plugins.lock.json";

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public PluginLockfile()
    {
        var path = Path.Combine(AppContext.BaseDirectory, RelativePath);
        var file = JsonSerializer.Deserialize<PluginLockFile>(File.ReadAllText(path), Options)
                   ?? throw new InvalidOperationException("plugins.lock.json is empty.");
        Entries = file.Packages;
    }

    public IReadOnlyList<PluginLockEntry> Entries { get; }

    public PluginLockEntry? Find(string packageId) =>
        Entries.FirstOrDefault(e => string.Equals(e.PackageId, packageId, StringComparison.Ordinal));
}

/// <summary>The rule pack currently "applied" by each mode. Applying a pack changes pricing rules for the lab.</summary>
public sealed class ActiveRulePacks
{
    private readonly ConcurrentDictionary<string, PluginApplyResponse> _active = new();

    public void Set(string mode, PluginApplyResponse pack) => _active[mode] = pack;

    public PluginApplyResponse? Get(string mode) => _active.GetValueOrDefault(mode);
}

public static class RulePackParser
{
    /// <summary>Extracts discount/tax percentages from a rule-pack payload. Throws <see cref="JsonException"/> if malformed.</summary>
    public static (decimal Discount, decimal Tax) Parse(string payloadJson)
    {
        using var doc = JsonDocument.Parse(payloadJson);
        var root = doc.RootElement;

        var discount = root.TryGetProperty("discountPercent", out var d) ? d.GetDecimal() : 0m;
        var tax = 0m;
        if (root.TryGetProperty("rules", out var rules) && rules.ValueKind == JsonValueKind.Array)
        {
            foreach (var rule in rules.EnumerateArray())
            {
                if (rule.TryGetProperty("taxPercent", out var t))
                {
                    tax += t.GetDecimal();
                }
            }
        }

        return (discount, tax);
    }

    public static byte[] Utf8(string value) => Encoding.UTF8.GetBytes(value);

    public static bool TryDecodeHex(string? hex, out byte[] bytes)
    {
        bytes = [];
        if (string.IsNullOrEmpty(hex) || hex.Length % 2 != 0)
        {
            return false;
        }

        try
        {
            bytes = Convert.FromHexString(hex);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static byte[] Hmac(byte[] key, byte[] data) => HMACSHA256.HashData(key, data);
}
