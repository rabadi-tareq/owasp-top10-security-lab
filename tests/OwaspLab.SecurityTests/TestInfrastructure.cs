using System.Collections.Concurrent;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OwaspLab.Api.Common;

namespace OwaspLab.SecurityTests;

public sealed record CapturedLog(string Category, LogLevel Level, string Message, string State)
{
    public string Everything => Message + "\n" + State;
}

/// <summary>Captures every log entry written by the app so tests can assert on what actually reached the logs.</summary>
public sealed class LogCapture : ILoggerProvider
{
    private readonly ConcurrentQueue<CapturedLog> _entries = new();

    public IReadOnlyList<CapturedLog> Entries => [.. _entries];

    public ILogger CreateLogger(string categoryName) => new CaptureLogger(categoryName, _entries);

    public void Dispose()
    {
    }

    private sealed class CaptureLogger(string category, ConcurrentQueue<CapturedLog> sink) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            var kv = state is IEnumerable<KeyValuePair<string, object?>> pairs
                ? string.Join(";", pairs.Select(p => $"{p.Key}={p.Value}"))
                : "";
            sink.Enqueue(new CapturedLog(category, logLevel, formatter(state, exception), kv));
        }
    }
}

/// <summary>Per-test isolated app instance backed by its own temporary SQLite database.</summary>
public sealed class LabFactory : WebApplicationFactory<Program>
{
    public const string UserHeader = "X-Lab-User";

    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"owasp-lab-test-{Guid.NewGuid():N}.db");
    private readonly string _environment;
    private readonly bool _enableVulnerable;
    private readonly bool _useKestrel;

    public LabFactory(string environment = "Development", bool enableVulnerable = true, bool useKestrel = false)
    {
        _environment = environment;
        _enableVulnerable = enableVulnerable;
        _useKestrel = useKestrel;
        if (useKestrel)
        {
            UseKestrel(0);
        }
    }

    public LogCapture Logs { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(_environment);
        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["SecurityLab:EnableVulnerableEndpoints"] = _enableVulnerable.ToString(),
            ["ConnectionStrings:Lab"] = $"Data Source={_dbPath}"
        }));
        builder.ConfigureLogging(logging => logging.AddProvider(Logs));
    }

    public HttpClient ClientFor(string? user = null)
    {
        var client = CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        if (_useKestrel)
        {
            client.BaseAddress = new Uri(ServerBaseAddress() + "/");
        }

        if (user is not null)
        {
            client.DefaultRequestHeaders.Add(UserHeader, user);
        }

        return client;
    }

    public T Get<T>() where T : notnull => Services.GetRequiredService<T>();

    public async Task<T> QueryDbAsync<T>(Func<AppDbContext, Task<T>> query)
    {
        using var scope = Services.CreateScope();
        return await query(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }

    public string ServerBaseAddress()
    {
        var addresses = Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses;
        return addresses.First().TrimEnd('/');
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (!disposing)
        {
            return;
        }

        SqliteConnection.ClearAllPools();
        foreach (var path in new[] { _dbPath, _dbPath + "-wal", _dbPath + "-shm", _dbPath + "-journal" })
        {
            try
            {
                File.Delete(path);
            }
            catch (IOException)
            {
                // best effort cleanup of the temp database
            }
        }
    }
}

public static class HttpExtensions
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static async Task<T> ReadAsync<T>(this HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<T>(Json))!;

    public static async Task<JsonDocument> ReadJsonAsync(this HttpResponseMessage response) =>
        JsonDocument.Parse(await response.Content.ReadAsStringAsync());

    public static StringContent JsonBody(string json) => new(json, System.Text.Encoding.UTF8, "application/json");
}
