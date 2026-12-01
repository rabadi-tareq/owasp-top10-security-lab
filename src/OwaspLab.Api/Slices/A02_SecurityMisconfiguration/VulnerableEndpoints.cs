using System.Runtime.InteropServices;
using Microsoft.Extensions.Options;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A02_SecurityMisconfiguration;

/// <summary>INTENTIONALLY VULNERABLE (A02): reflected CORS origin + credentials, no security headers, open diagnostics dump.</summary>
public static class A02VulnerableEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a02").WithTags("A02 Security Misconfiguration (vulnerable)");
        g.MapGet("/diagnostics", GetDiagnostics);
    }

    private static IResult GetDiagnostics(HttpContext context, IConfiguration configuration, IWebHostEnvironment env, IOptions<LabOptions> options)
    {
        // VULNERABILITY 1: any Origin is reflected and credentials are allowed -> credentialed cross-origin data theft.
        if (context.Request.Headers.TryGetValue("Origin", out var origin) && !string.IsNullOrEmpty(origin))
        {
            context.Response.Headers.AccessControlAllowOrigin = origin.ToString();
            context.Response.Headers.AccessControlAllowCredentials = "true";
            context.Response.Headers.Vary = "Origin";
        }

        // VULNERABILITY 2: no X-Content-Type-Options / X-Frame-Options / CSP / Referrer-Policy.
        // VULNERABILITY 3: unauthenticated diagnostics dump of configuration, environment and versions.
        var dump = new VulnerableDiagnosticsResponse(
            ConnectionString: configuration.GetConnectionString("Lab") ?? "",
            InternalApiKey: options.Value.FakeInternalApiKey ?? "FAKE-INTERNAL-API-KEY",
            Environment: new Dictionary<string, string>
            {
                ["ASPNETCORE_ENVIRONMENT"] = env.EnvironmentName,
                ["ContentRoot"] = env.ContentRootPath,
                ["MachineName"] = System.Environment.MachineName
            },
            FrameworkVersion: RuntimeInformation.FrameworkDescription,
            OsDescription: RuntimeInformation.OSDescription,
            Server: "Kestrel");

        return Results.Ok(dump);
    }
}
