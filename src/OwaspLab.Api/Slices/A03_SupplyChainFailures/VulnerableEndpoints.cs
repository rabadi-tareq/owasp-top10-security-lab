using System.Text.Json;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A03_SupplyChainFailures;

/// <summary>INTENTIONALLY VULNERABLE (A03): ingests and applies a rule pack with no provenance or integrity verification.</summary>
public static class A03VulnerableEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a03").WithTags("A03 Supply Chain Failures (vulnerable)");
        g.MapPost("/plugins/apply", Apply);
    }

    private static IResult Apply(PluginApplyRequest request, ActiveRulePacks active)
    {
        try
        {
            // VULNERABILITY: no source allowlist, no version pin, no SHA-256 digest check, no publisher signature check.
            var (discount, tax) = RulePackParser.Parse(request.PayloadJson);
            var applied = new PluginApplyResponse(request.PackageId, request.Version, true, discount, tax);
            active.Set("vulnerable", applied);
            return Results.Ok(applied);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
        {
            return Results.BadRequest(new ErrorResponse("Malformed rule pack."));
        }
    }
}
