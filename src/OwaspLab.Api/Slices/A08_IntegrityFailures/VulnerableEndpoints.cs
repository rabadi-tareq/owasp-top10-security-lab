using System.Text.Json;
using System.Text.Json.Nodes;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A08_IntegrityFailures;

/// <summary>INTENTIONALLY VULNERABLE (A08): unsigned webhook and deserialization that trusts a client-supplied $type.</summary>
public static class A08VulnerableEndpoints
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a08").WithTags("A08 Integrity Failures (vulnerable)");
        g.MapPost("/webhooks/payment", ReceiveAsync);
    }

    private static async Task<IResult> ReceiveAsync(HttpRequest request, AppDbContext db)
    {
        var raw = await A08Defaults.ReadBodyAsync(request);

        try
        {
            // VULNERABILITY 1: no signature / origin check at all - anyone can post a "payment confirmation".
            var node = JsonNode.Parse(raw)?.AsObject() ?? throw new JsonException("Body must be a JSON object.");

            // VULNERABILITY 2: the concrete type to instantiate is chosen by attacker-controlled metadata.
            var typeName = node["$type"]?.GetValue<string>();
            var type = typeName is null
                ? typeof(LegacyPaymentWebhook)
                : Type.GetType(typeName) ?? throw new JsonException("Unknown $type.");

            if (JsonSerializer.Deserialize(raw, type, Options) is not IWebhookAction action)
            {
                return Results.BadRequest(new ErrorResponse("Unsupported event."));
            }

            var status = await action.ApplyAsync(db);
            var invoiceId = node["invoiceId"]?.GetValue<string>() ?? "";
            return Results.Ok(new WebhookAck(invoiceId, status));
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException or ArgumentException)
        {
            return Results.BadRequest(new ErrorResponse(ex.Message));
        }
    }
}
