namespace OwaspLab.Api.Common;

public sealed class User
{
    public int Id { get; set; }
    public string Username { get; set; } = "";
    public string TenantId { get; set; } = "";
    public string Role { get; set; } = "";
    public decimal Balance { get; set; }

    /// <summary>PBKDF2 hash produced by <c>PasswordHasher&lt;User&gt;</c> (used by hardened login).</summary>
    public string PasswordHash { get; set; } = "";

    /// <summary>Unsalted SHA-256 hex digest, kept only so the vulnerable A07 login can demonstrate weak comparison.</summary>
    public string LegacySha256Hash { get; set; } = "";
}

public sealed class Invoice
{
    public string Id { get; set; } = "";
    public string OwnerUsername { get; set; } = "";
    public string TenantId { get; set; } = "";
    public decimal Amount { get; set; }
    public string Notes { get; set; } = "";
    public string Status { get; set; } = "Unpaid";
}

public sealed class Coupon
{
    public string Code { get; set; } = "";
    public decimal Credit { get; set; }
    public bool IsRedeemed { get; set; }
}

public sealed class Product
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public decimal Price { get; set; }
}

public sealed class Order
{
    public int Id { get; set; }
    public string Username { get; set; } = "";
    public string ProductId { get; set; } = "";
    public int Quantity { get; set; }
    public decimal UnitPrice { get; set; }
    public decimal Total { get; set; }
}

/// <summary>Accounts created through the A04 register endpoints (kept separate per mode).</summary>
public sealed class Account
{
    public int Id { get; set; }
    public string Mode { get; set; } = "";
    public string Username { get; set; } = "";
    public string PasswordHash { get; set; } = "";

    /// <summary>Plaintext PII. Only ever populated by the vulnerable endpoints.</summary>
    public string? TaxId { get; set; }

    /// <summary>IDataProtector-encrypted PII. Only populated by the hardened endpoints.</summary>
    public string? ProtectedTaxId { get; set; }
}
