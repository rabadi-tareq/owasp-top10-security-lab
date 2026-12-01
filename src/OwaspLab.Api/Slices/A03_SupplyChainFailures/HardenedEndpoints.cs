using System.Security.Cryptography;
using System.Text.Json;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A03_SupplyChainFailures;

/// <summary>HARDENED (A03): lockfile pin + source allowlist + SHA-256 digest + publisher signature; tamper alert on failure.</summary>
public static class A03HardenedEndpoints
{
    public const string TamperAlertKind = "SupplyChainTamper";

    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a03").WithTags("A03 Supply Chain Failures (hardened)");
        g.MapPost("/plugins/apply", Apply);
    }

    private static IResult Apply(
        PluginApplyRequest request, PluginLockfile lockfile, LabSecrets secrets, ActiveRulePacks active,
        ISecurityAlertSink alerts, TimeProvider time)
    {
        IResult Reject(string reason)
        {
            alerts.Raise(new SecurityAlertEvent(TamperAlertKind, request.PackageId ?? "(null)", 1, TimeSpan.Zero, time.GetUtcNow(), reason));
            return TypedResults.Problem(statusCode: StatusCodes.Status403Forbidden, title: "Plugin rejected.", detail: reason);
        }

        if (string.IsNullOrEmpty(request.PackageId) || string.IsNullOrEmpty(request.PayloadJson))
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "packageId and payloadJson are required.");
        }

        // 1. Package identity, exact pinned version and trusted source (blocks dependency confusion).
        var pinned = lockfile.Find(request.PackageId);
        if (pinned is null)
        {
            return Reject("Package is not present in plugins.lock.json.");
        }

        if (!string.Equals(request.Version, pinned.Version, StringComparison.Ordinal))
        {
            return Reject($"Version does not match the pinned version {pinned.Version}.");
        }

        if (!pinned.AllowedSources.Any(s => request.SourceUrl is not null && request.SourceUrl.StartsWith(s, StringComparison.Ordinal)))
        {
            return Reject("Source is not on the lockfile allowlist.");
        }

        // 2. Content digest pinned in the lockfile (constant-time comparison).
        var payloadBytes = RulePackParser.Utf8(request.PayloadJson);
        var actualDigest = SHA256.HashData(payloadBytes);
        if (!RulePackParser.TryDecodeHex(pinned.Sha256, out var pinnedDigest)
            || !CryptographicOperations.FixedTimeEquals(actualDigest, pinnedDigest))
        {
            return Reject("SHA-256 digest does not match the lockfile.");
        }

        // 3. Detached publisher signature (HMAC-SHA256 over the payload bytes).
        var expectedSignature = RulePackParser.Hmac(secrets.PluginPublisherKey, payloadBytes);
        if (!RulePackParser.TryDecodeHex(request.Signature, out var providedSignature)
            || !CryptographicOperations.FixedTimeEquals(expectedSignature, providedSignature))
        {
            return Reject("Publisher signature is invalid.");
        }

        try
        {
            var (discount, tax) = RulePackParser.Parse(request.PayloadJson);
            var applied = new PluginApplyResponse(pinned.PackageId, pinned.Version, true, discount, tax);
            active.Set("hardened", applied);
            return TypedResults.Ok(applied);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Malformed rule pack.");
        }
    }
}
