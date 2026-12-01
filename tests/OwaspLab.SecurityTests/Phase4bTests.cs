using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.Logging;
using OwaspLab.Api.Common;
using OwaspLab.Contracts;

namespace OwaspLab.SecurityTests;

public class A09_LoggingAlertingTests
{
    private const string ForgedUsername = "alice\r\n[INFO] Admin login succeeded for admin";
    private const string Secret = "sk-live-secret-999";

    [Fact]
    public async Task A09_Logging_Vulnerable_LeaksSecretAndAllowsLogForging()
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor();

        var response = await client.PostAsJsonAsync("/api/vulnerable/a09/audit-action", new AuditActionRequest(ForgedUsername, "export-data", Secret));
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);

        var entry = Assert.Single(factory.Logs.Entries, e => e.Category == "OwaspLab.A09.Vulnerable");
        Assert.Contains("\r\n[INFO] Admin login succeeded for admin", entry.Message); // forged log line
        Assert.Contains(Secret, entry.Message);                                         // secret leaked to logs

        // Repeated unauthorized attempts: no detection, no alert.
        for (var i = 0; i < 5; i++)
        {
            await client.PostAsJsonAsync("/api/vulnerable/a09/audit-action", new AuditActionRequest("mallory", "probe", $"bad-key-{i}"));
        }

        Assert.Empty(factory.Get<ISecurityAlertSink>().Snapshot());
    }

    [Fact]
    public async Task A09_Logging_Hardened_RedactsSecretSanitizesCrlfAndFiresAlert()
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor();

        // Valid key: audited with a sanitised username and a redacted key.
        var valid = await client.PostAsJsonAsync("/api/hardened/a09/audit-action",
            new AuditActionRequest(ForgedUsername, "export-data", factory.Get<LabSecrets>().AuditApiKey));
        Assert.Equal(HttpStatusCode.Accepted, valid.StatusCode);

        // Repeated invalid keys: each is rejected and the third crosses the alert threshold.
        for (var i = 0; i < 3; i++)
        {
            var bad = await client.PostAsJsonAsync("/api/hardened/a09/audit-action", new AuditActionRequest(ForgedUsername, "export-data", Secret));
            Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
        }

        var entries = factory.Logs.Entries;
        var audit = entries.Where(e => e.Category == "OwaspLab.A09.Hardened").ToList();
        Assert.Equal(4, audit.Count);

        Assert.All(audit, e =>
        {
            Assert.DoesNotContain('\r', e.Message);
            Assert.DoesNotContain('\n', e.Message);
            Assert.Contains("[REDACTED]", e.Message);
            Assert.Contains("alice__[INFO] Admin login succeeded for admin", e.Message);
        });

        // The secret must not appear anywhere in any log entry (message or structured state).
        Assert.DoesNotContain(entries, e => e.Everything.Contains(Secret, StringComparison.Ordinal));
        Assert.DoesNotContain(entries, e => e.Everything.Contains(factory.Get<LabSecrets>().AuditApiKey, StringComparison.Ordinal));

        var alert = Assert.Single(factory.Get<ISecurityAlertSink>().Snapshot());
        Assert.Equal(SecurityEventMonitor.RepeatedAuthFailureKind, alert.Kind);
        Assert.Equal(SecurityEventMonitor.Threshold, alert.Count);
        Assert.Contains(entries, e => e.Level == LogLevel.Warning && e.Message.StartsWith("SECURITY ALERT", StringComparison.Ordinal));
    }
}

public class A10_ExceptionalConditionsTests
{
    private static Task<decimal> Balance(LabFactory factory, string user) =>
        factory.QueryDbAsync(db => BalanceOps.GetBalanceAsync(db, user));

    [Fact]
    public async Task A10_Transfer_Vulnerable_FailsOpenLeaksStackTraceAndCorruptsBalance()
    {
        using var factory = new LabFactory();
        var client = factory.ClientFor();

        // Fail-open: the limit service is "down" and the transfer proceeds regardless (and the limit is 500).
        var outage = await client.PostAsJsonAsync("/api/vulnerable/a10/transfer",
            new TransferRequest("alice", "bob", 100m, false, SimulateLimitServiceOutage: true));
        Assert.Equal(HttpStatusCode.OK, outage.StatusCode);
        Assert.Equal(900m, await Balance(factory, "alice"));
        Assert.Equal(600m, await Balance(factory, "bob"));

        // Fault after the debit: stack trace leaks and the books are left inconsistent.
        var fault = await client.PostAsJsonAsync("/api/vulnerable/a10/transfer", new TransferRequest("alice", "bob", 100m, true));
        Assert.Equal(HttpStatusCode.InternalServerError, fault.StatusCode);
        var raw = await fault.Content.ReadAsStringAsync();
        Assert.Contains("stackTrace", raw);
        Assert.Contains("OwaspLab.Api", raw);
        Assert.Contains(" at ", raw);
        Assert.Equal(800m, await Balance(factory, "alice")); // debited
        Assert.Equal(600m, await Balance(factory, "bob"));   // never credited
    }

    [Fact]
    public async Task A10_Transfer_Hardened_FailsClosedRollsBackTransactionAndReturnsProblemDetails()
    {
        using var factory = new LabFactory();
        var alice = factory.ClientFor("alice");

        // Atomic rollback: a fault after the debit leaves both balances untouched.
        var fault = await alice.PostAsJsonAsync("/api/hardened/a10/transfer", new TransferRequest("alice", "bob", 100m, true));
        Assert.Equal(HttpStatusCode.InternalServerError, fault.StatusCode);
        Assert.Equal("application/problem+json", fault.Content.Headers.ContentType?.MediaType);
        var raw = await fault.Content.ReadAsStringAsync();
        using (var doc = System.Text.Json.JsonDocument.Parse(raw))
        {
            Assert.Equal(500, doc.RootElement.GetProperty("status").GetInt32());
            Assert.False(string.IsNullOrEmpty(doc.RootElement.GetProperty("traceId").GetString()));
        }

        Assert.DoesNotContain("OwaspLab.Api", raw);
        Assert.DoesNotContain("stackTrace", raw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(" at ", raw);
        Assert.DoesNotContain("Simulated fault", raw);
        Assert.Equal(1000m, await Balance(factory, "alice"));
        Assert.Equal(500m, await Balance(factory, "bob"));

        // Fail closed: if the limit service fails, the transfer is denied instead of proceeding.
        var outage = await alice.PostAsJsonAsync("/api/hardened/a10/transfer",
            new TransferRequest("alice", "bob", 100m, false, SimulateLimitServiceOutage: true));
        Assert.Equal(HttpStatusCode.Forbidden, outage.StatusCode);
        Assert.Equal(1000m, await Balance(factory, "alice"));

        // Limits and ownership are enforced.
        Assert.Equal(HttpStatusCode.UnprocessableEntity,
            (await alice.PostAsJsonAsync("/api/hardened/a10/transfer", new TransferRequest("alice", "bob", 600m, false))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await alice.PostAsJsonAsync("/api/hardened/a10/transfer", new TransferRequest("bob", "alice", 100m, false))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await factory.ClientFor().PostAsJsonAsync("/api/hardened/a10/transfer", new TransferRequest("alice", "bob", 100m, false))).StatusCode);

        // The happy path commits both sides atomically.
        var ok = await alice.PostAsJsonAsync("/api/hardened/a10/transfer", new TransferRequest("alice", "bob", 100m, false));
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal(900m, await Balance(factory, "alice"));
        Assert.Equal(600m, await Balance(factory, "bob"));
    }
}
