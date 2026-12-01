using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OwaspLab.Api.Slices.A01_BrokenAccessControl;
using OwaspLab.Api.Slices.A02_SecurityMisconfiguration;
using OwaspLab.Api.Slices.A03_SupplyChainFailures;
using OwaspLab.Api.Slices.A04_CryptographicFailures;
using OwaspLab.Api.Slices.A05_Injection;
using OwaspLab.Api.Slices.A06_InsecureDesign;
using OwaspLab.Api.Slices.A07_AuthenticationFailures;
using OwaspLab.Api.Slices.A08_IntegrityFailures;
using OwaspLab.Api.Slices.A09_LoggingAlerting;
using OwaspLab.Api.Slices.A10_ExceptionalConditions;
using OwaspLab.Contracts;
using OwaspLab.ServiceDefaults;
using Scalar.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

// ---- Options & shared services (all bound lazily so test/host overrides are honoured) ----
builder.Services.AddOptions<LabOptions>().BindConfiguration(LabOptions.Section);
builder.Services.AddSingleton<LabSecrets>();
builder.Services.AddSingleton(TimeProvider.System);

builder.Services.AddDbContext<AppDbContext>((sp, options) =>
    options.UseSqlite(sp.GetRequiredService<IConfiguration>().GetConnectionString("Lab")
        ?? throw new InvalidOperationException("ConnectionStrings:Lab is not configured.")));

builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();
builder.Services.AddExceptionHandler<GlobalExceptionHandler>();

// Ephemeral keys: lab data is rebuilt on every start, so persisted keys are unnecessary.
builder.Services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());

builder.Services.AddLabRedaction();
builder.Services.AddSingleton<ISecurityAlertSink, InMemorySecurityAlertSink>();
builder.Services.AddSingleton<SecurityEventMonitor>();

builder.Services.AddSingleton<PluginLockfile>();
builder.Services.AddSingleton<ActiveRulePacks>();
builder.Services.AddSingleton<TransferLimitChecker>();

// ---- AuthN / AuthZ ----
builder.Services
    .AddAuthentication(LabHeaderAuthHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, LabHeaderAuthHandler>(LabHeaderAuthHandler.SchemeName, _ => { })
    .AddJwtBearer(A07Defaults.BearerScheme, options => options.MapInboundClaims = false);

// A07: strict JWT validation, with the signing key resolved lazily from LabSecrets.
builder.Services.AddOptions<JwtBearerOptions>(A07Defaults.BearerScheme)
    .Configure<LabSecrets>((options, secrets) => options.TokenValidationParameters = A07Defaults.StrictValidation(secrets));

builder.Services.AddAuthorizationBuilder()
    .AddPolicy(A02Defaults.AdminPolicy, policy => policy.RequireAuthenticatedUser().RequireRole("Admin"));
builder.Services.AddSingleton<IAuthorizationHandler, InvoiceAccessHandler>();

// A02: strict CORS allowlist for hardened routes.
builder.Services.AddCors(options => options.AddPolicy(A02Defaults.StrictCorsPolicy, policy => policy
    .WithOrigins(A02Defaults.TrustedOrigin)
    .WithMethods("GET")
    .AllowCredentials()));

// A07: fixed-window rate limiting for the hardened login (429 after 5 attempts per window per client).
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy(A07Defaults.LoginRateLimitPolicy, httpContext => RateLimitPartition.GetFixedWindowLimiter(
        httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = A07Defaults.LoginPermitLimit,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        }));
});

var app = builder.Build();

// ---- A2.1 Responsible-lab safety gate (fail closed) ----
var lab = app.Services.GetRequiredService<IOptions<LabOptions>>().Value;
if (lab.EnableVulnerableEndpoints && !app.Environment.IsDevelopment())
{
    throw new InvalidOperationException(
        "SecurityLab:EnableVulnerableEndpoints must not be true outside the Development environment. Refusing to start.");
}

var mapVulnerable = lab.EnableVulnerableEndpoints && app.Environment.IsDevelopment();

await DbSeeder.InitializeAsync(app.Services);

// ---- Pipeline ----
app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseHardenedSecurityHeaders();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference();
    app.MapDefaultEndpoints();
}

app.MapGet("/", () => Results.Ok(new
{
    name = "OWASP Top 10:2025 Software Engineer Security Lab",
    docs = "/scalar/v1",
    vulnerableEndpointsEnabled = mapVulnerable
})).ExcludeFromDescription();

if (mapVulnerable)
{
    var vulnerable = app.MapGroup("/api/vulnerable");
    A01VulnerableEndpoints.Map(vulnerable);
    A01VulnerableEndpoints.MapInternalMetadata(app);
    A02VulnerableEndpoints.Map(vulnerable);
    A03VulnerableEndpoints.Map(vulnerable);
    A04VulnerableEndpoints.Map(vulnerable);
    A05VulnerableEndpoints.Map(vulnerable);
    A06VulnerableEndpoints.Map(vulnerable);
    A07VulnerableEndpoints.Map(vulnerable);
    A08VulnerableEndpoints.Map(vulnerable);
    A09VulnerableEndpoints.Map(vulnerable);
    A10VulnerableEndpoints.Map(vulnerable);
}

var hardened = app.MapGroup("/api/hardened");
A01HardenedEndpoints.Map(hardened);
A02HardenedEndpoints.Map(hardened);
A03HardenedEndpoints.Map(hardened);
A04HardenedEndpoints.Map(hardened);
A05HardenedEndpoints.Map(hardened);
A06HardenedEndpoints.Map(hardened);
A07HardenedEndpoints.Map(hardened);
A08HardenedEndpoints.Map(hardened);
A09HardenedEndpoints.Map(hardened);
A10HardenedEndpoints.Map(hardened);

app.Run();

// Required so WebApplicationFactory<Program> can reach the entry point from the test project.
public partial class Program;
