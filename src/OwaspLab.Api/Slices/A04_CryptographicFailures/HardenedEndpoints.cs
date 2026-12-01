using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OwaspLab.Api.Slices.A02_SecurityMisconfiguration;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A04_CryptographicFailures;

/// <summary>HARDENED (A04): salted PBKDF2 via PasswordHasher, IDataProtector encryption of PII at rest, masked exports.</summary>
public static class A04HardenedEndpoints
{
    private const string Mode = "hardened";

    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a04").WithTags("A04 Cryptographic Failures (hardened)");
        g.MapPost("/register", RegisterAsync);
        g.MapGet("/users/{username}/export", ExportAsync).RequireAuthorization(A02Defaults.AdminPolicy);
    }

    private static async Task<IResult> RegisterAsync(RegisterRequest request, AppDbContext db, IDataProtectionProvider dataProtection)
    {
        if (string.IsNullOrWhiteSpace(request.Username) || request.Username.Length > 64
            || string.IsNullOrEmpty(request.Password) || request.Password.Length < 8 || request.Password.Length > 128
            || string.IsNullOrWhiteSpace(request.TaxId) || request.TaxId.Length > 32)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Invalid registration data.");
        }

        if (await db.Accounts.AnyAsync(a => a.Mode == Mode && a.Username == request.Username))
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status409Conflict, title: "Username already exists.");
        }

        var account = new Account
        {
            Mode = Mode,
            Username = request.Username,
            ProtectedTaxId = dataProtection.CreateProtector(A04Helpers.ProtectorPurpose).Protect(request.TaxId)
        };
        account.PasswordHash = new PasswordHasher<Account>().HashPassword(account, request.Password);

        db.Accounts.Add(account);
        await db.SaveChangesAsync();

        // The hash is never returned to the client.
        return TypedResults.Ok(new RegisterResponse(request.Username, null));
    }

    private static async Task<IResult> ExportAsync(string username, AppDbContext db, IDataProtectionProvider dataProtection)
    {
        var account = await db.Accounts.AsNoTracking().FirstOrDefaultAsync(a => a.Mode == Mode && a.Username == username);
        if (account is null)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status404NotFound, title: "User not found.");
        }

        var taxId = dataProtection.CreateProtector(A04Helpers.ProtectorPurpose).Unprotect(account.ProtectedTaxId!);
        return TypedResults.Ok(new ExportResponse(account.Username, null, A04Helpers.MaskTaxId(taxId)));
    }
}
