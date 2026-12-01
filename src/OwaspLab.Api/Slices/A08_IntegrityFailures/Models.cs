using Microsoft.EntityFrameworkCore;

namespace OwaspLab.Api.Slices.A08_IntegrityFailures;

/// <summary>Events that can apply a state change when received. Used only by the vulnerable polymorphic deserializer.</summary>
public interface IWebhookAction
{
    Task<string> ApplyAsync(AppDbContext db);
}

public sealed class LegacyPaymentWebhook : IWebhookAction
{
    public string InvoiceId { get; set; } = "";
    public string Status { get; set; } = "";

    public async Task<string> ApplyAsync(AppDbContext db)
    {
        await db.Database.ExecuteSqlInterpolatedAsync($"UPDATE Invoices SET Status = {Status} WHERE Id = {InvoiceId}");
        return Status;
    }
}

/// <summary>
/// Internal back-office event that was never meant to be reachable from the internet. The vulnerable endpoint lets an
/// attacker select it through a <c>$type</c> discriminator (type confusion via untrusted type metadata).
/// </summary>
public sealed class AdminOverrideWebhook : IWebhookAction
{
    public string InvoiceId { get; set; } = "";
    public string Status { get; set; } = "";
    public string? Note { get; set; }

    public async Task<string> ApplyAsync(AppDbContext db)
    {
        await db.Database.ExecuteSqlInterpolatedAsync($"UPDATE Invoices SET Status = {Status}, Notes = {Note ?? ""} WHERE Id = {InvoiceId}");
        return Status;
    }
}

public static class A08Defaults
{
    public const string SignatureHeader = "X-Webhook-Signature";
    public static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(5);
    public static readonly string[] AllowedStatuses = ["Paid", "Failed"];

    public static async Task<string> ReadBodyAsync(HttpRequest request)
    {
        using var reader = new StreamReader(request.Body, System.Text.Encoding.UTF8);
        return await reader.ReadToEndAsync();
    }
}
