using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A08_IntegrityFailures;

/// <summary>HARDENED (A08): HMAC-SHA256 signature over the raw body, 5-minute freshness window, replay cache, strict contract.</summary>
public static class A08HardenedEndpoints
{
    private static readonly JsonSerializerOptions StrictOptions = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
    };

    private static readonly ConcurrentDictionary<string, DateTimeOffset> SeenEvents = new();

    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a08").WithTags("A08 Integrity Failures (hardened)");
        g.MapPost("/webhooks/payment", ReceiveAsync);
    }

    private static async Task<IResult> ReceiveAsync(HttpRequest request, AppDbContext db, LabSecrets secrets, TimeProvider time)
    {
        var raw = await A08Defaults.ReadBodyAsync(request);

        // 1. Authenticate the sender before parsing anything.
        var header = request.Headers[A08Defaults.SignatureHeader].ToString();
        var hex = header.StartsWith("sha256=", StringComparison.OrdinalIgnoreCase) ? header["sha256=".Length..] : header;
        var expected = HMACSHA256.HashData(secrets.WebhookSecret, Encoding.UTF8.GetBytes(raw));

        if (!A03_SupplyChainFailures.RulePackParser.TryDecodeHex(hex, out var provided)
            || !CryptographicOperations.FixedTimeEquals(expected, provided))
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status401Unauthorized, title: "Invalid webhook signature.");
        }

        // 2. Strict contract: no polymorphism, no $type, no unknown members.
        PaymentWebhookEvent? evt;
        try
        {
            evt = JsonSerializer.Deserialize<PaymentWebhookEvent>(raw, StrictOptions);
        }
        catch (JsonException)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Malformed webhook payload.");
        }

        if (evt is null || string.IsNullOrWhiteSpace(evt.EventId) || string.IsNullOrWhiteSpace(evt.InvoiceId)
            || !A08Defaults.AllowedStatuses.Contains(evt.Status, StringComparer.Ordinal))
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Invalid webhook payload.");
        }

        // 3. Replay protection: bounded age and one-time event ids.
        var now = time.GetUtcNow();
        var age = now - DateTimeOffset.FromUnixTimeSeconds(evt.Timestamp);
        if (age > A08Defaults.MaxAge || age < -TimeSpan.FromMinutes(1))
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status401Unauthorized, title: "Webhook timestamp outside the accepted window.");
        }

        foreach (var (id, seenAt) in SeenEvents)
        {
            if (now - seenAt > A08Defaults.MaxAge * 2)
            {
                SeenEvents.TryRemove(id, out _);
            }
        }

        if (!SeenEvents.TryAdd(evt.EventId, now))
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status409Conflict, title: "Duplicate webhook event.");
        }

        var updated = await db.Database.ExecuteSqlInterpolatedAsync($"UPDATE Invoices SET Status = {evt.Status} WHERE Id = {evt.InvoiceId}");
        if (updated == 0)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status404NotFound, title: "Unknown invoice.");
        }

        return TypedResults.Ok(new WebhookAck(evt.InvoiceId, evt.Status));
    }
}
