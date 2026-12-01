namespace OwaspLab.Api.Slices.A02_SecurityMisconfiguration;

public static class A02Defaults
{
    public const string TrustedOrigin = "https://portal.example.com";
    public const string StrictCorsPolicy = "StrictPortal";
    public const string AdminPolicy = "AdminOnly";
    public const string HardenedPathPrefix = "/api/hardened";

    /// <summary>Adds protective response headers to every hardened-route response (including 401/403/404/429).</summary>
    public static IApplicationBuilder UseHardenedSecurityHeaders(this IApplicationBuilder app) =>
        app.Use(async (context, next) =>
        {
            if (context.Request.Path.StartsWithSegments(HardenedPathPrefix))
            {
                var headers = context.Response.Headers;
                headers["X-Content-Type-Options"] = "nosniff";
                headers["X-Frame-Options"] = "DENY";
                headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
                headers["Referrer-Policy"] = "no-referrer";
            }

            await next();
        });
}
