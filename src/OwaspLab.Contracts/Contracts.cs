namespace OwaspLab.Contracts;

// ---------- Shared ----------
public sealed record ErrorResponse(string Error);

// ---------- A01 ----------
public sealed record InvoiceDto(string Id, string OwnerUsername, string TenantId, decimal Amount, string Status, string Notes);

public sealed record WebhookPreviewRequest(string Url);

public sealed record WebhookPreviewResponse(string Url, int StatusCode, string Body);

// ---------- A02 ----------
public sealed record VulnerableDiagnosticsResponse(
    string ConnectionString,
    string InternalApiKey,
    IReadOnlyDictionary<string, string> Environment,
    string FrameworkVersion,
    string OsDescription,
    string Server);

public sealed record HardenedDiagnosticsResponse(string Status);

// ---------- A03 ----------
public sealed record PluginApplyRequest(string PackageId, string Version, string SourceUrl, string PayloadJson, string Signature);

public sealed record PluginApplyResponse(string PackageId, string Version, bool Applied, decimal DiscountPercent, decimal TaxPercent);

// ---------- A04 ----------
public sealed record RegisterRequest(string Username, string Password, string TaxId);

public sealed record RegisterResponse(string Username, string? PasswordHash);

public sealed record ExportResponse(string Username, string? PasswordHash, string TaxId);

// ---------- A06 ----------
public sealed record CheckoutRequest(string ProductId, int Quantity, decimal? UnitPrice);

public sealed record CheckoutResponse(int OrderId, string ProductId, int Quantity, decimal UnitPrice, decimal Total, decimal Balance);

public sealed record CouponRedeemRequest(string Code);

public sealed record CouponRedeemResponse(string Code, decimal Credited, decimal Balance);

// ---------- A07 ----------
public sealed record LoginRequest(string Username, string Password);

public sealed record LoginResponse(string Token);

public sealed record ProfileResponse(string Subject, string Role, string Validation);

// ---------- A08 ----------
/// <summary>Strict, closed contract for the hardened payment webhook (no polymorphism, no extra members).</summary>
public sealed record PaymentWebhookEvent(string EventId, string InvoiceId, string Status, long Timestamp);

public sealed record WebhookAck(string InvoiceId, string Status);

// ---------- A09 ----------
public sealed record AuditActionRequest(string Username, string Action, string ApiKey);

public sealed record AuditActionResponse(bool Accepted);

/// <summary>Structured security alert raised when a detection threshold is crossed.</summary>
public sealed record SecurityAlertEvent(string Kind, string Subject, int Count, TimeSpan Window, DateTimeOffset OccurredAt, string Detail);

public interface ISecurityAlertSink
{
    void Raise(SecurityAlertEvent alert);

    IReadOnlyList<SecurityAlertEvent> Snapshot();
}

// ---------- A10 ----------
public sealed record TransferRequest(string FromUser, string ToUser, decimal Amount, bool SimulateFault, bool SimulateLimitServiceOutage = false);

public sealed record TransferResponse(decimal FromBalance, decimal ToBalance);
