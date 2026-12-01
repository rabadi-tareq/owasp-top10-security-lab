using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A07_AuthenticationFailures;

/// <summary>INTENTIONALLY VULNERABLE (A07): no throttling, user enumeration, non-constant-time compare, unverified JWT.</summary>
public static class A07VulnerableEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a07").WithTags("A07 Authentication Failures (vulnerable)");
        g.MapPost("/login", LoginAsync);
        g.MapGet("/profile", Profile);
    }

    private static async Task<IResult> LoginAsync(LoginRequest request, AppDbContext db, LabSecrets secrets, TimeProvider time)
    {
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Username == request.Username);
        if (user is null)
        {
            // VULNERABILITY: distinct message -> user enumeration.
            return Results.Json(new ErrorResponse("User not found"), statusCode: StatusCodes.Status401Unauthorized);
        }

        // VULNERABILITY: plain string == comparison (non-constant time) against an unsalted hash, and no rate limiting.
        if (A04_CryptographicFailures.A04Helpers.UnsaltedSha256Hex(request.Password) == user.LegacySha256Hash)
        {
            return Results.Ok(new LoginResponse(A07Defaults.IssueToken(user, secrets, time)));
        }

        return Results.Json(new ErrorResponse("Wrong password"), statusCode: StatusCodes.Status401Unauthorized);
    }

    private static IResult Profile(HttpRequest request)
    {
        var header = request.Headers.Authorization.ToString();
        if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return Results.Json(new ErrorResponse("Missing bearer token"), statusCode: StatusCodes.Status401Unauthorized);
        }

        try
        {
            // VULNERABILITY: the token is only decoded - signature, issuer, audience and exp are never validated.
            var token = new JsonWebTokenHandler().ReadJsonWebToken(header["Bearer ".Length..].Trim());
            var subject = token.GetClaim("sub").Value;
            var role = token.TryGetClaim("role", out var roleClaim) ? roleClaim.Value : "User";
            return Results.Ok(new ProfileResponse(subject, role, "NONE (signature and expiry not verified)"));
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return Results.Json(new ErrorResponse("Malformed token"), statusCode: StatusCodes.Status401Unauthorized);
        }
    }
}
