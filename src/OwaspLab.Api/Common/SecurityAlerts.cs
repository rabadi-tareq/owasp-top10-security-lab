using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using OwaspLab.Contracts;
using OwaspLab.ServiceDefaults;

namespace OwaspLab.Api.Common;

/// <summary>
/// In-memory <see cref="ISecurityAlertSink"/>. Every alert is emitted as a structured log, an OpenTelemetry
/// metric increment and an Activity event, so the Aspire dashboard shows security events next to normal telemetry.
/// </summary>
public sealed partial class InMemorySecurityAlertSink(ILogger<InMemorySecurityAlertSink> logger) : ISecurityAlertSink
{
    private static readonly ActivitySource Source = new(Extensions.SecurityTelemetryName);
    private static readonly Meter Meter = new(Extensions.SecurityTelemetryName);
    private static readonly Counter<long> AlertCounter = Meter.CreateCounter<long>("owasp_lab.security_alerts");

    private readonly ConcurrentQueue<SecurityAlertEvent> _alerts = new();

    public void Raise(SecurityAlertEvent alert)
    {
        _alerts.Enqueue(alert);
        AlertCounter.Add(1, new KeyValuePair<string, object?>("kind", alert.Kind));

        using var activity = Source.StartActivity("security.alert");
        activity?.SetTag("security.alert.kind", alert.Kind);
        activity?.SetTag("security.alert.subject", alert.Subject);
        activity?.SetTag("security.alert.count", alert.Count);

        LogAlert(logger, alert.Kind, alert.Subject, alert.Count, alert.Window.TotalSeconds, alert.Detail);
    }

    public IReadOnlyList<SecurityAlertEvent> Snapshot() => [.. _alerts];

    [LoggerMessage(EventId = 9100, Level = LogLevel.Warning,
        Message = "SECURITY ALERT {Kind} subject={Subject} count={Count} windowSeconds={WindowSeconds} detail={Detail}")]
    private static partial void LogAlert(ILogger logger, string kind, string subject, int count, double windowSeconds, string detail);
}

/// <summary>Sliding-window counter that raises a <see cref="SecurityAlertEvent"/> once a failure threshold is reached.</summary>
public sealed class SecurityEventMonitor(ISecurityAlertSink sink, TimeProvider time)
{
    public const string RepeatedAuthFailureKind = "RepeatedAuthFailure";
    public const int Threshold = 3;
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(60);

    private readonly ConcurrentDictionary<string, Queue<DateTimeOffset>> _failures = new();

    public void RecordAuthFailure(string subject, string detail)
    {
        var now = time.GetUtcNow();
        var queue = _failures.GetOrAdd(subject, _ => new Queue<DateTimeOffset>());
        int count;
        bool alert;

        lock (queue)
        {
            while (queue.Count > 0 && now - queue.Peek() > Window)
            {
                queue.Dequeue();
            }

            queue.Enqueue(now);
            count = queue.Count;
            alert = count == Threshold;
        }

        if (alert)
        {
            sink.Raise(new SecurityAlertEvent(RepeatedAuthFailureKind, subject, count, Window, now, detail));
        }
    }
}
