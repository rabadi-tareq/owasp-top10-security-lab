using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OwaspLab.Api.Common;
using OwaspLab.Api.Slices.A08_IntegrityFailures;
using OwaspLab.Contracts;

namespace OwaspLab.SecurityTests;

public class A06_InsecureDesignTests
{
    [Fact]
    public async Task A06_Checkout_Vulnerable_TrustsClientPrice()
    {
        using var factory = new LabFactory();

        var response = await factory.ClientFor("alice").PostAsJsonAsync("/api/vulnerable/a06/checkout", new CheckoutRequest("PROD-1", 1, 0.01m));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var order = await response.ReadAsync<CheckoutResponse>();
        Assert.Equal(0.01m, order.Total);
        Assert.Equal(999.99m, order.Balance);
    }

    [Fact]
    public async Task A06_Checkout_Hardened_EnforcesServerPrice()
    {
        using var factory = new LabFactory();
        var alice = factory.ClientFor("alice");

        var response = await alice.PostAsJsonAsync("/api/hardened/a06/checkout", new CheckoutRequest("PROD-1", 1, 0.01m));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var order = await response.ReadAsync<CheckoutResponse>();
        Assert.Equal(500m, order.UnitPrice);
        Assert.Equal(500m, order.Total);
        Assert.Equal(500m, order.Balance);

        // Over-spending and invalid quantities are rejected.
        var tooMany = await alice.PostAsJsonAsync("/api/hardened/a06/checkout", new CheckoutRequest("PROD-1", 3, null));
        Assert.Equal(HttpStatusCode.PaymentRequired, tooMany.StatusCode);
        var negative = await alice.PostAsJsonAsync("/api/hardened/a06/checkout", new CheckoutRequest("PROD-1", -1, null));
        Assert.Equal(HttpStatusCode.BadRequest, negative.StatusCode);
        Assert.Equal(500m, await factory.QueryDbAsync(db => BalanceOps.GetBalanceAsync(db, "alice")));
    }

    private static async Task<HttpStatusCode[]> RedeemConcurrentlyAsync(LabFactory factory, string mode, int count)
    {
        var client = factory.ClientFor("alice");
        var tasks = Enumerable.Range(0, count)
            .Select(_ => client.PostAsJsonAsync($"/api/{mode}/a06/coupons/redeem", new CouponRedeemRequest("SAVE50")))
            .ToArray();
        var responses = await Task.WhenAll(tasks);
        return [.. responses.Select(r => r.StatusCode)];
    }

    [Fact]
    public async Task A06_Coupon_Vulnerable_AllowsConcurrentDoubleSpend()
    {
        using var factory = new LabFactory();

        var statuses = await RedeemConcurrentlyAsync(factory, "vulnerable", 5);

        var successes = statuses.Count(s => s == HttpStatusCode.OK);
        Assert.True(successes > 1, $"Expected a double-spend, got {successes} successful redemption(s).");
        var balance = await factory.QueryDbAsync(db => BalanceOps.GetBalanceAsync(db, "alice"));
        Assert.Equal(1000m + 50m * successes, balance);
    }

    [Fact]
    public async Task A06_Coupon_Hardened_AllowsSingleRedemptionOnly()
    {
        using var factory = new LabFactory();

        var statuses = await RedeemConcurrentlyAsync(factory, "hardened", 5);

        Assert.Equal(1, statuses.Count(s => s == HttpStatusCode.OK));
        Assert.Equal(4, statuses.Count(s => s == HttpStatusCode.Conflict));
        Assert.Equal(1050m, await factory.QueryDbAsync(db => BalanceOps.GetBalanceAsync(db, "alice")));
    }
}

public class A07_AuthenticationTests
{
    private static string Base64Url(string json) => Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(json));

    private static string ForgedUnsignedToken() =>
        $"{Base64Url("{\"alg\":\"none\",\"typ\":\"JWT\"}")}.{Base64Url("{\"sub\":\"admin\",\"role\":\"Admin\"}")}.";

    /// <summary>A token signed with the real key but already expired.</summary>
    private static string ExpiredSignedToken(LabFactory factory) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = "owasp-lab",
        Audience = "owasp-lab-api",
        IssuedAt = DateTime.UtcNow.AddHours(-3),
        NotBefore = DateTime.UtcNow.AddHours(-3),
        Expires = DateTime.UtcNow.AddHours(-2),
        Claims = new Dictionary<string, object> { ["sub"] = "alice", ["role"] = "User" },
        SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(factory.Get<LabSecrets>().JwtKey), SecurityAlgorithms.HmacSha256)
    });

    private static string WrongKeyToken() => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = "owasp-lab",
        Audience = "owasp-lab-api",
        Expires = DateTime.UtcNow.AddMinutes(10),
        Claims = new Dictionary<string, object> { ["sub"] = "admin", ["role"] = "Admin" },
        SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(32)), SecurityAlgorithms.HmacSha256)
    });

    private static HttpRequestMessage Profile(string mode, string token)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, $"/api/{mode}/a07/profile");
        request.Headers.TryAddWithoutValidation("Authorization", $"Bearer {token}");
        return request;
    }

    [Fact]
    public async Task A07_Jwt_Vulnerable_AcceptsForgedUnsignedToken()
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor();

        var forged = await client.SendAsync(Profile("vulnerable", ForgedUnsignedToken()));
        Assert.Equal(HttpStatusCode.OK, forged.StatusCode);
        var profile = await forged.ReadAsync<ProfileResponse>();
        Assert.Equal("admin", profile.Subject);
        Assert.Equal("Admin", profile.Role);

        // Expired and wrongly-signed tokens are accepted too: neither signature nor exp is checked.
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Profile("vulnerable", ExpiredSignedToken(factory)))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Profile("vulnerable", WrongKeyToken()))).StatusCode);

        // No throttling: 20 rapid attempts are all processed, and error messages enumerate users.
        var attempts = new List<HttpResponseMessage>();
        for (var i = 0; i < 20; i++)
        {
            attempts.Add(await client.PostAsJsonAsync("/api/vulnerable/a07/login", new LoginRequest("alice", $"wrong-{i}")));
        }

        Assert.DoesNotContain(attempts, r => r.StatusCode == HttpStatusCode.TooManyRequests);
        Assert.Contains("Wrong password", await attempts[0].Content.ReadAsStringAsync());
        var unknown = await client.PostAsJsonAsync("/api/vulnerable/a07/login", new LoginRequest("nobody", "x"));
        Assert.Contains("User not found", await unknown.Content.ReadAsStringAsync());

        // The legitimate flow works.
        var login = await client.PostAsJsonAsync("/api/vulnerable/a07/login", new LoginRequest("alice", DbSeeder.AlicePassword));
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
    }

    [Fact]
    public async Task A07_Jwt_Hardened_RejectsForgedTokenAndRateLimitsLogin()
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor();

        // Forged / expired / wrongly signed tokens are rejected.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Profile("hardened", ForgedUnsignedToken()))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Profile("hardened", ExpiredSignedToken(factory)))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Profile("hardened", WrongKeyToken()))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/hardened/a07/profile")).StatusCode);

        // Attempt 1: a real login yields a token that is accepted.
        var login = await client.PostAsJsonAsync("/api/hardened/a07/login", new LoginRequest("alice", DbSeeder.AlicePassword));
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        var token = (await login.ReadAsync<LoginResponse>()).Token;
        var profile = await client.SendAsync(Profile("hardened", token));
        Assert.Equal(HttpStatusCode.OK, profile.StatusCode);
        Assert.Equal("alice", (await profile.ReadAsync<ProfileResponse>()).Subject);

        // Attempts 2-3: unknown user and wrong password are indistinguishable.
        var unknown = await client.PostAsJsonAsync("/api/hardened/a07/login", new LoginRequest("nobody", "x"));
        var wrong = await client.PostAsJsonAsync("/api/hardened/a07/login", new LoginRequest("alice", "wrong"));
        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        using var unknownBody = await unknown.ReadJsonAsync();
        using var wrongBody = await wrong.ReadJsonAsync();
        Assert.Equal("Invalid credentials", unknownBody.RootElement.GetProperty("title").GetString());
        Assert.Equal("Invalid credentials", wrongBody.RootElement.GetProperty("title").GetString());

        // Attempts 4-5 are still processed; attempts 6+ are throttled.
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 6; i++)
        {
            statuses.Add((await client.PostAsJsonAsync("/api/hardened/a07/login", new LoginRequest("alice", $"wrong-{i}"))).StatusCode);
        }

        Assert.Equal(HttpStatusCode.Unauthorized, statuses[0]);
        Assert.Equal(HttpStatusCode.Unauthorized, statuses[1]);
        Assert.All(statuses.Skip(2), s => Assert.Equal(HttpStatusCode.TooManyRequests, s));
    }
}

public class A08_IntegrityTests
{
    private static string Body(string eventId, string invoiceId, string status, long? timestamp = null) =>
        JsonSerializer.Serialize(
            new PaymentWebhookEvent(eventId, invoiceId, status, timestamp ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds()),
            HttpExtensions.Json);

    private static HttpRequestMessage Post(string mode, string body, string? signature)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, $"/api/{mode}/a08/webhooks/payment") { Content = HttpExtensions.JsonBody(body) };
        if (signature is not null)
        {
            request.Headers.Add("X-Webhook-Signature", signature);
        }

        return request;
    }

    private static string Sign(LabFactory factory, string body) =>
        Convert.ToHexString(HMACSHA256.HashData(factory.Get<LabSecrets>().WebhookSecret, Encoding.UTF8.GetBytes(body))).ToLowerInvariant();

    private static Task<string> InvoiceStatus(LabFactory factory, string id) =>
        factory.QueryDbAsync(db => db.Invoices.AsNoTracking().Where(i => i.Id == id).Select(i => i.Status).SingleAsync());

    [Fact]
    public async Task A08_Webhook_Vulnerable_AcceptsUnsignedPayload()
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor();

        var forged = await client.SendAsync(Post("vulnerable", "{ \"invoiceId\": \"INV-1001\", \"status\": \"Paid\" }", signature: null));

        Assert.Equal(HttpStatusCode.OK, forged.StatusCode);
        Assert.Equal("Paid", await InvoiceStatus(factory, "INV-1001"));

        // Untrusted $type metadata selects an internal-only event type (type confusion).
        var typeName = typeof(AdminOverrideWebhook).AssemblyQualifiedName;
        var confusion = await client.SendAsync(Post("vulnerable",
            $"{{ \"$type\": \"{typeName}\", \"invoiceId\": \"INV-2001\", \"status\": \"Void\", \"note\": \"pwned\" }}", signature: null));

        Assert.Equal(HttpStatusCode.OK, confusion.StatusCode);
        Assert.Equal("Void", await InvoiceStatus(factory, "INV-2001"));
    }

    [Fact]
    public async Task A08_Webhook_Hardened_RequiresValidHmacSignature()
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor();

        // Forged: no signature / wrong signature.
        var unsigned = Body(Guid.NewGuid().ToString(), "INV-1001", "Paid");
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Post("hardened", unsigned, null))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Post("hardened", unsigned, new string('a', 64)))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Post("hardened", unsigned, "not-hex"))).StatusCode);
        Assert.Equal("Unpaid", await InvoiceStatus(factory, "INV-1001"));

        // A signature over a different body does not validate a tampered body.
        var tampered = unsigned.Replace("INV-1001", "INV-2001", StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Post("hardened", tampered, Sign(factory, unsigned)))).StatusCode);

        // Stale (replayed) but correctly signed message.
        var old = Body(Guid.NewGuid().ToString(), "INV-1001", "Paid", DateTimeOffset.UtcNow.AddMinutes(-10).ToUnixTimeSeconds());
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Post("hardened", old, Sign(factory, old)))).StatusCode);

        // $type metadata is rejected by the strict contract even with a valid signature.
        var typed = $"{{\"$type\":\"{typeof(AdminOverrideWebhook).AssemblyQualifiedName}\",\"eventId\":\"x1\",\"invoiceId\":\"INV-1001\",\"status\":\"Paid\",\"timestamp\":{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}}}";
        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(Post("hardened", typed, Sign(factory, typed)))).StatusCode);
        Assert.Equal("Unpaid", await InvoiceStatus(factory, "INV-1001"));

        // Genuine, fresh, correctly signed webhook is accepted exactly once.
        var genuine = Body(Guid.NewGuid().ToString(), "INV-1001", "Paid");
        var signature = Sign(factory, genuine);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Post("hardened", genuine, signature))).StatusCode);
        Assert.Equal("Paid", await InvoiceStatus(factory, "INV-1001"));
        Assert.Equal(HttpStatusCode.Conflict, (await client.SendAsync(Post("hardened", genuine, "sha256=" + signature))).StatusCode);
    }
}
