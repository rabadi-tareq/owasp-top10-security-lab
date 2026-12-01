var builder = DistributedApplication.CreateBuilder(args);

// Local-only lab: the API runs in Development so the intentionally vulnerable endpoints are enabled.
builder.AddProject<Projects.OwaspLab_Api>("api")
    .WithEnvironment("ASPNETCORE_ENVIRONMENT", "Development")
    .WithHttpHealthCheck("/health");

builder.Build().Run();
