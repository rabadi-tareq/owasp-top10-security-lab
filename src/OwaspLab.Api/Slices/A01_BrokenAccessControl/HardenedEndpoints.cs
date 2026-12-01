using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A01_BrokenAccessControl;

/// <summary>HARDENED (A01): tenant-scoped query + resource-based authorization; SSRF guard.</summary>
public static class A01HardenedEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a01").WithTags("A01 Broken Access Control (hardened)");

        g.MapGet("/invoices/{invoiceId}", GetInvoiceAsync).RequireAuthorization();
        g.MapPost("/webhook-preview", WebhookPreviewAsync).RequireAuthorization();
    }

    private static async Task<IResult> GetInvoiceAsync(
        string invoiceId, ClaimsPrincipal user, AppDbContext db, IAuthorizationService authorization)
    {
        // Query filter: other tenants' invoices are indistinguishable from non-existent ones.
        var tenant = user.Tenant();
        var invoice = await db.Invoices.AsNoTracking().FirstOrDefaultAsync(i => i.Id == invoiceId && i.TenantId == tenant);
        if (invoice is null)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status404NotFound, title: "Invoice not found.");
        }

        var result = await authorization.AuthorizeAsync(user, invoice, new InvoiceAccessRequirement());
        if (!result.Succeeded)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status403Forbidden, title: "Access denied.");
        }

        return TypedResults.Ok(new InvoiceDto(invoice.Id, invoice.OwnerUsername, invoice.TenantId, invoice.Amount, invoice.Status, invoice.Notes));
    }

    private static async Task<IResult> WebhookPreviewAsync(
        WebhookPreviewRequest request, IOptions<LabOptions> options, CancellationToken ct)
    {
        var (allowed, reason) = await SsrfGuard.ValidateAsync(request.Url, options.Value.SsrfAllowedHosts, ct);
        if (!allowed)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "URL rejected.", detail: reason);
        }

        try
        {
            using var client = SsrfGuard.CreateSafeClient();
            using var response = await client.GetAsync(request.Url, HttpCompletionOption.ResponseHeadersRead, ct);
            var body = await ReadLimitedAsync(response, ct);
            return TypedResults.Ok(new WebhookPreviewResponse(request.Url, (int)response.StatusCode, body));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status502BadGateway, title: "Preview failed.");
        }
    }

    private static async Task<string> ReadLimitedAsync(HttpResponseMessage response, CancellationToken ct)
    {
        const int limit = 64 * 1024;
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[limit];
        var read = 0;
        int n;
        while (read < limit && (n = await stream.ReadAsync(buffer.AsMemory(read, limit - read), ct)) > 0)
        {
            read += n;
        }

        return System.Text.Encoding.UTF8.GetString(buffer, 0, read);
    }
}
