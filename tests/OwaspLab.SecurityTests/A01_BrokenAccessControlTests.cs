using System.Net;
using System.Net.Http.Json;
using OwaspLab.Api.Slices.A01_BrokenAccessControl;
using OwaspLab.Contracts;

namespace OwaspLab.SecurityTests;

public class A01_BrokenAccessControlTests
{
    [Fact]
    public async Task A01_Idor_Vulnerable_AllowsCrossTenantAccess()
    {
        using var factory = new LabFactory();
        var alice = factory.ClientFor("alice");

        var response = await alice.GetAsync("/api/vulnerable/a01/invoices/INV-2001");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var invoice = await response.ReadAsync<InvoiceDto>();
        Assert.Equal("bob", invoice.OwnerUsername);
        Assert.Equal("tenant-b", invoice.TenantId);
        Assert.Contains("IBAN", invoice.Notes);
    }

    [Fact]
    public async Task A01_Idor_Hardened_BlocksCrossTenantAccess()
    {
        using var factory = new LabFactory();

        var crossTenant = await factory.ClientFor("alice").GetAsync("/api/hardened/a01/invoices/INV-2001");
        Assert.Equal(HttpStatusCode.NotFound, crossTenant.StatusCode);
        Assert.DoesNotContain("IBAN", await crossTenant.Content.ReadAsStringAsync());

        // Legitimate access still works: owner and same-tenant admin.
        var own = await factory.ClientFor("alice").GetAsync("/api/hardened/a01/invoices/INV-1001");
        Assert.Equal(HttpStatusCode.OK, own.StatusCode);
        var admin = await factory.ClientFor("admin").GetAsync("/api/hardened/a01/invoices/INV-1001");
        Assert.Equal(HttpStatusCode.OK, admin.StatusCode);

        // And the reverse direction is blocked too.
        var bobSeesAlice = await factory.ClientFor("bob").GetAsync("/api/hardened/a01/invoices/INV-1001");
        Assert.Equal(HttpStatusCode.NotFound, bobSeesAlice.StatusCode);

        var anonymous = await factory.ClientFor().GetAsync("/api/hardened/a01/invoices/INV-1001");
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
    }

    [Fact]
    public async Task A01_Ssrf_Vulnerable_LeaksInternalMetadata()
    {
        // Real Kestrel on a loopback port so the "internal" service is a genuine network endpoint.
        using var factory = new LabFactory(useKestrel: true);
        var client = factory.ClientFor("alice");
        var target = $"{factory.ServerBaseAddress()}/internal/secret-metadata";

        var response = await client.PostAsJsonAsync("/api/vulnerable/a01/webhook-preview", new WebhookPreviewRequest(target));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var preview = await response.ReadAsync<WebhookPreviewResponse>();
        Assert.Contains("FAKE-IAM-ROLE-CREDENTIAL", preview.Body);
    }

    [Theory]
    [InlineData("http://127.0.0.1:5000/internal/secret-metadata")] // plain http (the spec's exploit URL shape)
    [InlineData("https://127.0.0.1/internal/secret-metadata")]
    [InlineData("https://localhost/internal/secret-metadata")]
    [InlineData("https://[::1]/internal/secret-metadata")]
    [InlineData("https://169.254.169.254/latest/meta-data/")]
    [InlineData("https://10.0.0.5/admin")]
    [InlineData("https://192.168.1.10/admin")]
    [InlineData("https://172.16.0.1/admin")]
    [InlineData("file:///c:/windows/win.ini")]
    [InlineData("not a url")]
    public async Task A01_Ssrf_Hardened_BlocksLoopbackUrl(string url)
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor("alice");

        var response = await client.PostAsJsonAsync("/api/hardened/a01/webhook-preview", new WebhookPreviewRequest(url));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.DoesNotContain("FAKE-IAM-ROLE-CREDENTIAL", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A01_Ssrf_Hardened_BlocksRealKestrelInternalEndpoint()
    {
        using var factory = new LabFactory(useKestrel: true);
        var client = factory.ClientFor("alice");
        var target = $"{factory.ServerBaseAddress()}/internal/secret-metadata";

        var response = await client.PostAsJsonAsync("/api/hardened/a01/webhook-preview", new WebhookPreviewRequest(target));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("1.1.1.1", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("10.1.2.3", false)]
    [InlineData("172.31.255.255", false)]
    [InlineData("172.32.0.1", true)]
    [InlineData("192.168.0.1", false)]
    [InlineData("169.254.169.254", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd00::1", false)]
    [InlineData("::ffff:127.0.0.1", false)]
    public void A01_SsrfGuard_ClassifiesAddresses(string ip, bool expectedPublic) =>
        Assert.Equal(expectedPublic, SsrfGuard.IsPublicAddress(IPAddress.Parse(ip)));
}
