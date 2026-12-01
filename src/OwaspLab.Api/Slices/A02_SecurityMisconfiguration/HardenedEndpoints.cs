using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A02_SecurityMisconfiguration;

/// <summary>HARDENED (A02): strict CORS allowlist, security headers (middleware), Admin-only liveness metadata.</summary>
public static class A02HardenedEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a02").WithTags("A02 Security Misconfiguration (hardened)");

        g.MapGet("/diagnostics", () => TypedResults.Ok(new HardenedDiagnosticsResponse("Healthy")))
            .RequireCors(A02Defaults.StrictCorsPolicy)
            .RequireAuthorization(A02Defaults.AdminPolicy);
    }
}
