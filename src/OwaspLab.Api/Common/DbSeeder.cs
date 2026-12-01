using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace OwaspLab.Api.Common;

public static class DbSeeder
{
    // Lab-only demo credentials. They protect nothing real.
    public const string AlicePassword = "Alice#Lab2025";
    public const string BobPassword = "Bob#Lab2025";
    public const string AdminPassword = "Admin#Lab2025";

    public static async Task InitializeAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

        // The lab database is disposable demo data: it is rebuilt on every start.
        await db.Database.EnsureDeletedAsync();
        await db.Database.EnsureCreatedAsync();
        await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL;");

        var hasher = new PasswordHasher<User>();

        User NewUser(string name, string tenant, string role, decimal balance, string password)
        {
            var user = new User
            {
                Username = name,
                TenantId = tenant,
                Role = role,
                Balance = balance,
                LegacySha256Hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(password))).ToLowerInvariant()
            };
            user.PasswordHash = hasher.HashPassword(user, password);
            return user;
        }

        db.Users.AddRange(
            NewUser("alice", "tenant-a", "User", 1000m, AlicePassword),
            NewUser("bob", "tenant-b", "User", 500m, BobPassword),
            NewUser("admin", "tenant-a", "Admin", 0m, AdminPassword));

        db.Invoices.AddRange(
            new Invoice
            {
                Id = "INV-1001",
                OwnerUsername = "alice",
                TenantId = "tenant-a",
                Amount = 4200m,
                Status = "Unpaid",
                Notes = "Sensitive: internal margin is 42 percent, renewal discount approved by CFO."
            },
            new Invoice
            {
                Id = "INV-2001",
                OwnerUsername = "bob",
                TenantId = "tenant-b",
                Amount = 9800m,
                Status = "Unpaid",
                Notes = "Confidential payout details: IBAN DE89 3704 0044 0532 0130 00, payout to bob."
            });

        db.Coupons.Add(new Coupon { Code = "SAVE50", Credit = 50m, IsRedeemed = false });
        db.Products.Add(new Product { Id = "PROD-1", Name = "Enterprise License", Price = 500m });

        await db.SaveChangesAsync();
    }
}

/// <summary>Atomic, SQL-level balance operations (balances are stored as integer cents).</summary>
public static class BalanceOps
{
    public static long ToCents(decimal amount) => (long)Math.Round(amount * 100m, MidpointRounding.AwayFromZero);

    public static Task<int> CreditAsync(AppDbContext db, string username, decimal amount, CancellationToken ct = default)
    {
        var cents = ToCents(amount);
        return db.Database.ExecuteSqlInterpolatedAsync($"UPDATE Users SET Balance = Balance + {cents} WHERE Username = {username}", ct);
    }

    /// <summary>Debits without any sufficient-funds guard (used by the vulnerable labs).</summary>
    public static Task<int> DebitUncheckedAsync(AppDbContext db, string username, decimal amount, CancellationToken ct = default)
    {
        var cents = ToCents(amount);
        return db.Database.ExecuteSqlInterpolatedAsync($"UPDATE Users SET Balance = Balance - {cents} WHERE Username = {username}", ct);
    }

    /// <summary>Debits only when funds are sufficient; returns the number of affected rows (0 = rejected).</summary>
    public static Task<int> TryDebitAsync(AppDbContext db, string username, decimal amount, CancellationToken ct = default)
    {
        var cents = ToCents(amount);
        return db.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE Users SET Balance = Balance - {cents} WHERE Username = {username} AND Balance >= {cents}", ct);
    }

    public static async Task<decimal> GetBalanceAsync(AppDbContext db, string username, CancellationToken ct = default) =>
        await db.Users.AsNoTracking().Where(u => u.Username == username).Select(u => u.Balance).SingleOrDefaultAsync(ct);
}
