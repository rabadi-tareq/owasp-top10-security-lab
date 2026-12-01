using System.Net;

namespace OwaspLab.SecurityTests;

public class SafetyGateTests
{
    [Fact]
    public void Startup_Throws_WhenVulnerableEndpointsEnabledInProduction()
    {
        using var factory = new LabFactory(environment: "Production", enableVulnerable: true);

        var ex = Record.Exception(() => factory.CreateClient());

        Assert.NotNull(ex);
        Assert.Contains("EnableVulnerableEndpoints", Flatten(ex));
    }

    [Fact]
    public async Task Production_WithFlagOff_DoesNotMapVulnerableRoutes_ButServesHardenedRoutes()
    {
        using var factory = new LabFactory(environment: "Production", enableVulnerable: false);
        var alice = factory.ClientFor("alice");

        var vulnerable = await alice.GetAsync("/api/vulnerable/a01/invoices/INV-2001");
        var hardened = await alice.GetAsync("/api/hardened/a01/invoices/INV-1001");

        Assert.Equal(HttpStatusCode.NotFound, vulnerable.StatusCode);
        Assert.Equal(HttpStatusCode.OK, hardened.StatusCode);
    }

    [Fact]
    public async Task Development_WithFlagOff_DoesNotMapVulnerableRoutes()
    {
        using var factory = new LabFactory(environment: "Development", enableVulnerable: false);

        var vulnerable = await factory.ClientFor("alice").GetAsync("/api/vulnerable/a01/invoices/INV-2001");

        Assert.Equal(HttpStatusCode.NotFound, vulnerable.StatusCode);
    }

    [Fact]
    public async Task MalformedJson_ReturnsBadRequestProblemDetails_NotServerError()
    {
        using var factory = new LabFactory();
        using var content = new StringContent("{bad", System.Text.Encoding.UTF8, "application/json");

        var response = await factory.ClientFor("alice").PostAsync("/api/hardened/a06/checkout", content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    private static string Flatten(Exception? ex)
    {
        var parts = new List<string>();
        for (var e = ex; e is not null; e = e.InnerException)
        {
            parts.Add(e.Message);
        }

        return string.Join(" | ", parts);
    }
}
