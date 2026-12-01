using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A07_AuthenticationFailures;

/// <summary>HARDENED (A07): rate-limited login, uniform errors, PBKDF2 verification, full JWT validation.</summary>
public static class A07HardenedEndpoints
{
    // Verified when the user does not exist so response time does not reveal valid usernames.
    private static readonly string DummyHash = new PasswordHasher<User>().HashPassword(new User(), "dummy-password-for-timing");

    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a07").WithTags("A07 Authentication Failures (hardened)");

        g.MapPost("/login", LoginAsync).RequireRateLimiting(A07Defaults.LoginRateLimitPolicy);
        g.MapGet("/profile", Profile).RequireAuthorization(policy => policy
            .AddAuthenticationSchemes(A07Defaults.BearerScheme)
            .RequireAuthenticatedUser());
    }

    private static async Task<IResult> LoginAsync(LoginRequest request, AppDbContext db, LabSecrets secrets, TimeProvider time)
    {
        var hasher = new PasswordHasher<User>();
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Username == request.Username);

        var hash = user?.PasswordHash ?? DummyHash;
        var result = hasher.VerifyHashedPassword(user ?? new User(), hash, request.Password ?? "");

        if (user is null || result == PasswordVerificationResult.Failed)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status401Unauthorized, title: "Invalid credentials");
        }

        return TypedResults.Ok(new LoginResponse(A07Defaults.IssueToken(user, secrets, time)));
    }

    private static IResult Profile(ClaimsPrincipal user) =>
        TypedResults.Ok(new ProfileResponse(user.Identity?.Name ?? "", user.FindFirstValue("role") ?? "User", "Full JWT validation"));
}
