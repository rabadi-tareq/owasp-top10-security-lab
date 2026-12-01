using System.Security.Cryptography;
using System.Text;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A09_LoggingAlerting;

/// <summary>HARDENED (A09): structured source-generated logging, CRLF sanitisation, redaction and threshold alerting.</summary>
public static partial class A09HardenedEndpoints
{
    public const string LoggerCategory = "OwaspLab.A09.Hardened";

    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a09").WithTags("A09 Logging & Alerting (hardened)");
        g.MapPost("/audit-action", AuditAction);
    }

    private static IResult AuditAction(
        AuditActionRequest request, HttpContext context, ILoggerFactory loggerFactory,
        LogRedaction redaction, LabSecrets secrets, SecurityEventMonitor monitor)
    {
        var logger = loggerFactory.CreateLogger(LoggerCategory);

        var username = LogRedaction.Sanitize(request.Username);
        var action = LogRedaction.Sanitize(request.Action);
        var redactedKey = redaction.Redact(request.ApiKey);

        var keyIsValid = CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(Encoding.UTF8.GetBytes(request.ApiKey ?? "")),
            SHA256.HashData(Encoding.UTF8.GetBytes(secrets.AuditApiKey)));

        if (!keyIsValid)
        {
            var source = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            LogRejected(logger, username, action, redactedKey, source);
            monitor.RecordAuthFailure(source, "Repeated invalid API key on /audit-action");
            return TypedResults.Problem(statusCode: StatusCodes.Status401Unauthorized, title: "Unauthorized.");
        }

        LogAudit(logger, username, action, redactedKey);
        return TypedResults.Accepted((string?)null, new AuditActionResponse(true));
    }

    // apiKey is already redacted by LogRedaction. Do not add a data-classification attribute here: the generator then omits the value.
    [LoggerMessage(EventId = 9001, Level = LogLevel.Information, Message = "Audit action. User={Username} Action={Action} ApiKey={ApiKey}")]
    private static partial void LogAudit(ILogger logger, string username, string action, string apiKey);

    [LoggerMessage(EventId = 9002, Level = LogLevel.Warning,
        Message = "Rejected audit action (invalid credentials). User={Username} Action={Action} ApiKey={ApiKey} Source={Source}")]
    private static partial void LogRejected(ILogger logger, string username, string action, string apiKey, string source);
}
