using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace OwaspLab.Api.Common;

/// <summary>
/// Lab-only authentication stand-in: the caller picks a seeded user through the <c>X-Lab-User</c> header.
/// It exists so every lab can be replayed as alice, bob or admin from a .http file or xUnit test.
/// (A07 demonstrates real JWT handling separately.) Never use this scheme outside the lab.
/// </summary>
public sealed class LabHeaderAuthHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    AppDbContext db) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "LabHeader";
    public const string HeaderName = "X-Lab-User";
    public const string TenantClaim = "tenant";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(HeaderName, out var header) || string.IsNullOrWhiteSpace(header))
        {
            return AuthenticateResult.NoResult();
        }

        var username = header.ToString();
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Username == username);
        if (user is null)
        {
            return AuthenticateResult.Fail("Unknown lab user.");
        }

        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.Role, user.Role),
            new Claim(TenantClaim, user.TenantId)
        ], SchemeName);

        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }
}

public static class PrincipalExtensions
{
    public static string Username(this ClaimsPrincipal user) => user.Identity?.Name ?? "";

    public static string Tenant(this ClaimsPrincipal user) => user.FindFirstValue(LabHeaderAuthHandler.TenantClaim) ?? "";
}
