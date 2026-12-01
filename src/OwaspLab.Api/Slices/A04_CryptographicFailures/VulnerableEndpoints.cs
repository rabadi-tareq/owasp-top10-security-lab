using Microsoft.EntityFrameworkCore;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A04_CryptographicFailures;

/// <summary>INTENTIONALLY VULNERABLE (A04): unsalted fast hash and plaintext PII at rest and in exports.</summary>
public static class A04VulnerableEndpoints
{
    private const string Mode = "vulnerable";

    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a04").WithTags("A04 Cryptographic Failures (vulnerable)");
        g.MapPost("/register", RegisterAsync);
        g.MapGet("/users/{username}/export", ExportAsync);
    }

    private static async Task<IResult> RegisterAsync(RegisterRequest request, AppDbContext db)
    {
        if (await db.Accounts.AnyAsync(a => a.Mode == Mode && a.Username == request.Username))
        {
            return Results.Conflict(new ErrorResponse("Username already exists."));
        }

        // VULNERABILITY: unsalted SHA-256 (identical passwords -> identical digests, trivially rainbow-tabled) and plaintext PII.
        var hash = A04Helpers.UnsaltedSha256Hex(request.Password);
        db.Accounts.Add(new Account { Mode = Mode, Username = request.Username, PasswordHash = hash, TaxId = request.TaxId });
        await db.SaveChangesAsync();

        return Results.Ok(new RegisterResponse(request.Username, hash));
    }

    private static async Task<IResult> ExportAsync(string username, AppDbContext db)
    {
        var account = await db.Accounts.AsNoTracking().FirstOrDefaultAsync(a => a.Mode == Mode && a.Username == username);
        return account is null
            ? Results.NotFound()
            : Results.Ok(new ExportResponse(account.Username, account.PasswordHash, account.TaxId ?? ""));
    }
}
