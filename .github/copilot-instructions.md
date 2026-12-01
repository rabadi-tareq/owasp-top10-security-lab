# Repository Engineering Instructions for GitHub Copilot

## Tech Stack & Strict Rules
- Target `.NET 10` (`net10.0`) and C# 14 with nullable reference types enabled and file-scoped namespaces.
- Use NuGet Central Package Management (`Directory.Packages.props`) with lock files enabled (`RestorePackagesWithLockFile=true`).
- This is an educational OWASP Top 10:2025 security lab covering all 10 risks. Every lab slice MUST contain both a clearly isolated `VulnerableEndpoints` implementation and a `HardenedEndpoints` implementation.
- NEVER map `/api/vulnerable/*` endpoints unless BOTH `app.Environment.IsDevelopment()` AND `SecurityLab:EnableVulnerableEndpoints == true`. Fail closed on startup if enabled in Production.
- Never suppress compiler warnings globally; if a vulnerable lab intentionally uses unsafe APIs (e.g., `FromSqlRaw`), scope any `#pragma warning disable` strictly to that single vulnerable method with a comment explaining the intentional vulnerability.

## Architecture & Style
- Organize by vertical slice under `src/OwaspLab.Api/Slices/{OwaspId}_{Name}/`.
- Keep shared DTOs in `OwaspLab.Contracts` as immutable `sealed record` types.
- Use ASP.NET Core Minimal APIs with typed results and RFC 9457 `ProblemDetails` on all hardened endpoints.

## Testing Standards
- Use xUnit + `WebApplicationFactory<Program>` with isolated SQLite databases per test (see `LabFactory`).
- Every OWASP lab (A01–A10) MUST have paired tests: one proving the exploit succeeds on `/api/vulnerable/...` and one proving the exact same exploit is blocked on `/api/hardened/...`.
- After every phase, run `dotnet build` and `dotnet test` and ensure 100% of tests pass before moving on.
