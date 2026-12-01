using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A01_BrokenAccessControl;

/// <summary>INTENTIONALLY VULNERABLE (A01): IDOR/BOLA and SSRF. Only mapped in Development with the safety flag on.</summary>
public static class A01VulnerableEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a01").WithTags("A01 Broken Access Control (vulnerable)");

        g.MapGet("/invoices/{invoiceId}", GetInvoiceAsync).RequireAuthorization();
        g.MapPost("/webhook-preview", WebhookPreviewAsync);
    }

    /// <summary>Simulated internal-only metadata service (the SSRF target). Reachable from loopback only.</summary>
    public static void MapInternalMetadata(IEndpointRouteBuilder app) =>
        app.MapGet("/internal/secret-metadata", (HttpContext ctx, IOptions<LabOptions> options) =>
        {
            var remote = ctx.Connection.RemoteIpAddress;
            if (remote is not null && !IPAddress.IsLoopback(remote))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            return Results.Json(new
            {
                instance = "internal-metadata-service",
                iamRoleCredential = options.Value.FakeInternalSecret ?? "FAKE-INTERNAL-SECRET"
            });
        }).ExcludeFromDescription();

    private static async Task<IResult> GetInvoiceAsync(string invoiceId, AppDbContext db)
    {
        // VULNERABILITY: no ownership / tenant check - any authenticated user can read any invoice by id.
        var invoice = await db.Invoices.FindAsync(invoiceId);
        return invoice is null
            ? Results.NotFound()
            : Results.Ok(new InvoiceDto(invoice.Id, invoice.OwnerUsername, invoice.TenantId, invoice.Amount, invoice.Status, invoice.Notes));
    }

    private static async Task<IResult> WebhookPreviewAsync(WebhookPreviewRequest request, CancellationToken ct)
    {
        try
        {
            // VULNERABILITY: user-supplied URL fetched server-side with no scheme/host/IP validation.
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
            var body = await client.GetStringAsync(request.Url, ct);
            return Results.Ok(new WebhookPreviewResponse(request.Url, StatusCodes.Status200OK, body));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException or UriFormatException)
        {
            return Results.Json(new ErrorResponse(ex.Message), statusCode: StatusCodes.Status502BadGateway);
        }
    }
}
