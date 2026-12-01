using System.Diagnostics;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace OwaspLab.Api.Common;

/// <summary>
/// A10: converts any unhandled exception into an RFC 9457 ProblemDetails response with a trace id and no internals.
/// The full exception is logged server-side only.
/// </summary>
public sealed partial class GlobalExceptionHandler(ILogger<GlobalExceptionHandler> logger, IProblemDetailsService problemDetails)
    : IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(HttpContext httpContext, Exception exception, CancellationToken cancellationToken)
    {
        var traceId = Activity.Current?.TraceId.ToString() ?? httpContext.TraceIdentifier;

        // Malformed client input (e.g. invalid JSON) is a client error, not a server fault.
        if (exception is BadHttpRequestException badRequest)
        {
            httpContext.Response.StatusCode = badRequest.StatusCode;
            var clientProblem = new ProblemDetails
            {
                Status = badRequest.StatusCode,
                Title = "The request is invalid.",
                Detail = "The request could not be parsed.",
                Type = "https://www.rfc-editor.org/rfc/rfc9110#section-15.5.1"
            };
            clientProblem.Extensions["traceId"] = traceId;
            return await problemDetails.TryWriteAsync(new ProblemDetailsContext { HttpContext = httpContext, ProblemDetails = clientProblem });
        }

        LogUnhandled(logger, exception, traceId);

        httpContext.Response.StatusCode = StatusCodes.Status500InternalServerError;

        var problem = new ProblemDetails
        {
            Status = StatusCodes.Status500InternalServerError,
            Title = "An unexpected error occurred.",
            Detail = "The request could not be completed. Quote the trace id when contacting support.",
            Type = "https://www.rfc-editor.org/rfc/rfc9110#section-15.6.1"
        };
        problem.Extensions["traceId"] = traceId;

        return await problemDetails.TryWriteAsync(new ProblemDetailsContext
        {
            HttpContext = httpContext,
            ProblemDetails = problem,
            Exception = null
        });
    }

    [LoggerMessage(EventId = 10001, Level = LogLevel.Error, Message = "Unhandled exception (traceId={TraceId})")]
    private static partial void LogUnhandled(ILogger logger, Exception exception, string traceId);
}
