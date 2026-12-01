using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OwaspLab.Api.Common;
using OwaspLab.Contracts;

namespace OwaspLab.SecurityTests;

public class A02_SecurityMisconfigurationTests
{
    private const string EvilOrigin = "https://evil-attacker.example";

    private static HttpRequestMessage Diagnostics(string mode, string? origin)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, $"/api/{mode}/a02/diagnostics");
        if (origin is not null)
        {
            request.Headers.Add("Origin", origin);
        }

        return request;
    }

    [Fact]
    public async Task A02_Config_Vulnerable_ReflectsArbitraryCorsAndLeaksDiagnostics()
    {
        using var factory = new LabFactory();

        var response = await factory.ClientFor().SendAsync(Diagnostics("vulnerable", EvilOrigin));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(EvilOrigin, response.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.Equal("true", response.Headers.GetValues("Access-Control-Allow-Credentials").Single());
        Assert.False(response.Headers.Contains("X-Content-Type-Options"));
        Assert.False(response.Headers.Contains("X-Frame-Options"));
        Assert.False(response.Content.Headers.Contains("Content-Security-Policy") || response.Headers.Contains("Content-Security-Policy"));

        var dump = await response.ReadAsync<VulnerableDiagnosticsResponse>();
        Assert.Contains("Data Source=", dump.ConnectionString);
        Assert.StartsWith("FAKE-INTERNAL-API-KEY", dump.InternalApiKey);
        Assert.NotEmpty(dump.FrameworkVersion);
    }

    [Fact]
    public async Task A02_Config_Hardened_EnforcesCorsSecurityHeadersAndAuth()
    {
        using var factory = new LabFactory();

        // Authentication and authorization are required (and error responses still carry security headers).
        var anonymous = await factory.ClientFor().SendAsync(Diagnostics("hardened", EvilOrigin));
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        Assert.Equal("nosniff", anonymous.Headers.GetValues("X-Content-Type-Options").Single());

        var asUser = await factory.ClientFor("alice").SendAsync(Diagnostics("hardened", EvilOrigin));
        Assert.Equal(HttpStatusCode.Forbidden, asUser.StatusCode);

        // Admin from an untrusted origin: data is minimal and no CORS grant is issued.
        var response = await factory.ClientFor("admin").SendAsync(Diagnostics("hardened", EvilOrigin));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("default-src 'none'; frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());

        var body = await response.ReadAsync<HardenedDiagnosticsResponse>();
        Assert.Equal("Healthy", body.Status);
        var raw = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("Data Source", raw);

        // The one trusted origin is still allowed.
        var trusted = await factory.ClientFor("admin").SendAsync(Diagnostics("hardened", "https://portal.example.com"));
        Assert.Equal("https://portal.example.com", trusted.Headers.GetValues("Access-Control-Allow-Origin").Single());
    }
}

public class A03_SupplyChainTests
{
    public const string LegitPayload = "{\"rules\":[{\"id\":\"US-STATE-TAX\",\"taxPercent\":7.25}],\"discountPercent\":0}";
    public const string TamperedPayload = "{\"rules\":[],\"discountPercent\":100}";
    public const string TrustedSource = "https://plugins.lab.example/tax-rules-us/1.2.0";

    private static string Sign(LabFactory factory, string payload) =>
        Convert.ToHexString(HMACSHA256.HashData(factory.Get<LabSecrets>().PluginPublisherKey, Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();

    [Fact]
    public async Task A03_SupplyChain_Vulnerable_AppliesTamperedUnpinnedPlugin()
    {
        using var factory = new LabFactory();
        var request = new PluginApplyRequest("tax-rules-us", "99.0.0", "https://evil.example/pkg", TamperedPayload, "not-a-signature");

        var response = await factory.ClientFor().PostAsJsonAsync("/api/vulnerable/a03/plugins/apply", request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await response.ReadAsync<PluginApplyResponse>();
        Assert.True(result.Applied);
        Assert.Equal(100m, result.DiscountPercent);
    }

    [Fact]
    public async Task A03_SupplyChain_Hardened_RejectsTamperedDigestAndUnpinnedVersion()
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor();
        var url = "/api/hardened/a03/plugins/apply";

        // Dependency confusion: higher version from an untrusted source.
        var confusion = await client.PostAsJsonAsync(url,
            new PluginApplyRequest("tax-rules-us", "99.0.0", "https://evil.example/pkg", LegitPayload, Sign(factory, LegitPayload)));
        Assert.Equal(HttpStatusCode.Forbidden, confusion.StatusCode);

        // Pinned version and source, but tampered content (even with a "valid" signature over the tampered bytes).
        var tampered = await client.PostAsJsonAsync(url,
            new PluginApplyRequest("tax-rules-us", "1.2.0", TrustedSource, TamperedPayload, Sign(factory, TamperedPayload)));
        Assert.Equal(HttpStatusCode.Forbidden, tampered.StatusCode);

        // Pinned version, source and content, but a bad publisher signature.
        var badSignature = await client.PostAsJsonAsync(url,
            new PluginApplyRequest("tax-rules-us", "1.2.0", TrustedSource, LegitPayload, new string('0', 64)));
        Assert.Equal(HttpStatusCode.Forbidden, badSignature.StatusCode);

        // Unknown package.
        var unknown = await client.PostAsJsonAsync(url,
            new PluginApplyRequest("left-pad-evil", "1.0.0", TrustedSource, LegitPayload, Sign(factory, LegitPayload)));
        Assert.Equal(HttpStatusCode.Forbidden, unknown.StatusCode);

        var alerts = factory.Get<ISecurityAlertSink>().Snapshot();
        Assert.Equal(4, alerts.Count(a => a.Kind == "SupplyChainTamper"));

        // The genuine, pinned and signed pack is accepted.
        var legit = await client.PostAsJsonAsync(url,
            new PluginApplyRequest("tax-rules-us", "1.2.0", TrustedSource, LegitPayload, Sign(factory, LegitPayload)));
        Assert.Equal(HttpStatusCode.OK, legit.StatusCode);
        var applied = await legit.ReadAsync<PluginApplyResponse>();
        Assert.Equal(0m, applied.DiscountPercent);
        Assert.Equal(7.25m, applied.TaxPercent);
    }
}

public class A04_CryptographicFailuresTests
{
    private const string SharedPassword = "Sup3r-Secret-Pass!";
    private const string TaxId = "123-45-6789";

    [Fact]
    public async Task A04_Vulnerable_ProducesIdenticalUnsaltedHashesAndPlaintextPii()
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor();

        var first = await (await client.PostAsJsonAsync("/api/vulnerable/a04/register", new RegisterRequest("carol", SharedPassword, TaxId))).ReadAsync<RegisterResponse>();
        var second = await (await client.PostAsJsonAsync("/api/vulnerable/a04/register", new RegisterRequest("dave", SharedPassword, TaxId))).ReadAsync<RegisterResponse>();

        Assert.Equal(first.PasswordHash, second.PasswordHash);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(SharedPassword))).ToLowerInvariant(), first.PasswordHash);

        var export = await (await client.GetAsync("/api/vulnerable/a04/users/carol/export")).ReadAsync<ExportResponse>();
        Assert.Equal(TaxId, export.TaxId);

        var stored = await factory.QueryDbAsync(db => db.Accounts.AsNoTracking().SingleAsync(a => a.Mode == "vulnerable" && a.Username == "carol"));
        Assert.Equal(TaxId, stored.TaxId);
    }

    [Fact]
    public async Task A04_Hardened_ProducesUniqueSaltedHashesAndMaskedPii()
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor();

        var first = await client.PostAsJsonAsync("/api/hardened/a04/register", new RegisterRequest("carol", SharedPassword, TaxId));
        var second = await client.PostAsJsonAsync("/api/hardened/a04/register", new RegisterRequest("dave", SharedPassword, TaxId));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Null((await first.ReadAsync<RegisterResponse>()).PasswordHash);
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);

        var accounts = await factory.QueryDbAsync(db => db.Accounts.AsNoTracking().Where(a => a.Mode == "hardened").OrderBy(a => a.Username).ToListAsync());
        Assert.Equal(2, accounts.Count);
        Assert.NotEqual(accounts[0].PasswordHash, accounts[1].PasswordHash);

        var hasher = new PasswordHasher<Account>();
        Assert.Equal(PasswordVerificationResult.Success, hasher.VerifyHashedPassword(accounts[0], accounts[0].PasswordHash, SharedPassword));

        // PII is encrypted at rest: no plaintext column, and the ciphertext does not contain the value.
        Assert.All(accounts, a =>
        {
            Assert.Null(a.TaxId);
            Assert.False(string.IsNullOrEmpty(a.ProtectedTaxId));
            Assert.DoesNotContain(TaxId, a.ProtectedTaxId);
        });

        // Exports are admin-only and masked.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/hardened/a04/users/carol/export")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await factory.ClientFor("alice").GetAsync("/api/hardened/a04/users/carol/export")).StatusCode);

        var export = await (await factory.ClientFor("admin").GetAsync("/api/hardened/a04/users/carol/export")).ReadAsync<ExportResponse>();
        Assert.Equal("***-**-6789", export.TaxId);
        Assert.Null(export.PasswordHash);
    }
}

public class A05_InjectionTests
{
    private static string Url(string mode, string term) => $"/api/{mode}/a05/invoices/search?term={Uri.EscapeDataString(term)}";

    [Fact]
    public async Task A05_SqlInjection_Vulnerable_DumpsAllInvoices()
    {
        using var factory = new LabFactory();

        var response = await factory.ClientFor("alice").GetAsync(Url("vulnerable", "' OR 1=1 --"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var invoices = await response.ReadAsync<List<InvoiceDto>>();
        Assert.Equal(2, invoices.Count);
        Assert.Contains(invoices, i => i.OwnerUsername == "bob");
    }

    [Fact]
    public async Task A05_SqlInjection_Hardened_TreatsPayloadAsLiteral()
    {
        using var factory = new LabFactory();
        var alice = factory.ClientFor("alice");

        var injected = await alice.GetAsync(Url("hardened", "' OR 1=1 --"));
        Assert.Equal(HttpStatusCode.OK, injected.StatusCode);
        Assert.Empty(await injected.ReadAsync<List<InvoiceDto>>());

        // LIKE wildcards are escaped as well, so "%" is just a literal percent sign.
        var wildcard = await alice.GetAsync(Url("hardened", "%"));
        Assert.Empty(await wildcard.ReadAsync<List<InvoiceDto>>());

        // Legitimate searches still work and stay scoped to the caller.
        var legit = await (await alice.GetAsync(Url("hardened", "margin"))).ReadAsync<List<InvoiceDto>>();
        Assert.Equal("INV-1001", Assert.Single(legit).Id);
        var crossUser = await (await alice.GetAsync(Url("hardened", "IBAN"))).ReadAsync<List<InvoiceDto>>();
        Assert.Empty(crossUser);

        Assert.Equal(HttpStatusCode.Unauthorized, (await factory.ClientFor().GetAsync(Url("hardened", "x"))).StatusCode);
    }
}
