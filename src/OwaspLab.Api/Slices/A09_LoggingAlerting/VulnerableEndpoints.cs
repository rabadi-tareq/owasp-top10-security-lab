using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A09_LoggingAlerting;

/// <summary>INTENTIONALLY VULNERABLE (A09): log forging, secret leakage and no alerting.</summary>
public static class A09VulnerableEndpoints
{
    public const string LoggerCategory = "OwaspLab.A09.Vulnerable";

    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a09").WithTags("A09 Logging & Alerting (vulnerable)");
        g.MapPost("/audit-action", AuditAction);
    }

    private static IResult AuditAction(AuditActionRequest request, ILoggerFactory loggerFactory)
    {
        var logger = loggerFactory.CreateLogger(LoggerCategory);

        // VULNERABILITY: raw input is interpolated into the message template. CR/LF in the username forges extra log lines,
        // the API key is written to the log in plaintext, and nothing tracks failed attempts or raises alerts.
#pragma warning disable CA2254, CA1848 // Intentional: unstructured, interpolated log message for the lab.
        logger.LogInformation($"User {request.Username} ran {request.Action} with key {request.ApiKey}");
#pragma warning restore CA2254, CA1848

        return Results.Accepted(value: new AuditActionResponse(true));
    }
}
