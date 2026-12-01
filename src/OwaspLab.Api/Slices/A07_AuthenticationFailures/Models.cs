using System.Security.Claims;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace OwaspLab.Api.Slices.A07_AuthenticationFailures;

public static class A07Defaults
{
    public const string Issuer = "owasp-lab";
    public const string Audience = "owasp-lab-api";
    public const string BearerScheme = "Bearer";
    public const string LoginRateLimitPolicy = "login";
    public const int LoginPermitLimit = 5;
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromMinutes(15);

    public static string IssueToken(User user, LabSecrets secrets, TimeProvider time)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now.Add(TokenLifetime),
            Subject = new ClaimsIdentity(
            [
                new Claim("sub", user.Username),
                new Claim("role", user.Role),
                new Claim("tenant", user.TenantId)
            ]),
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(secrets.JwtKey), SecurityAlgorithms.HmacSha256)
        };

        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    public static TokenValidationParameters StrictValidation(LabSecrets secrets) => new()
    {
        ValidateIssuer = true,
        ValidIssuer = Issuer,
        ValidateAudience = true,
        ValidAudience = Audience,
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = new SymmetricSecurityKey(secrets.JwtKey),
        RequireSignedTokens = true,
        ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
        ValidateLifetime = true,
        RequireExpirationTime = true,
        ClockSkew = TimeSpan.Zero,
        NameClaimType = "sub",
        RoleClaimType = "role"
    };
}
