# Implementation Status & Hand-off Notes

_Source spec: "OWASP Top 10 (2025) SWE Security Lab — Architecture & Implementation Spec" (v1.1)._
_Last verified: full solution builds with 0 errors; `dotnet test` = **51 / 51 passing** (~15 s); `dotnet restore --locked-mode` OK; `dotnet list package --vulnerable --include-transitive` reports nothing._

## 1. Summary

All ten OWASP Top 10:2025 labs (A01–A10, with A01 split into IDOR and SSRF) are implemented as vertical slices. Each has a vulnerable and a hardened implementation, and each has paired tests. The Aspire AppHost, `.http` workbook, CI workflow, Copilot instructions and README are in place. The API was also run for real and the main exploit/defence scenarios were verified with `curl`.

## 2. How to run

```powershell
dotnet test                                           # all exploit/defence tests
dotnet run --project src/OwaspLab.AppHost             # Aspire host (starts the API in Development)
dotnet run --project src/OwaspLab.Api --launch-profile http   # API only, http://localhost:5000
```

- Scalar UI: `http://localhost:5000/scalar/v1`; OpenAPI: `/openapi/v1.json`; health: `/health`.
- Exploit workbook: `requests/owasp-exploits.http`. For the A08 hardened (signed) webhook run `requests/sign-webhook.ps1` to get a fresh body and signature.
- The SDK is pinned by `global.json` (10.0.303, `rollForward: latestFeature`). The machine's default SDK is 11, so keep `global.json`.
- `git` was not on PATH in the authoring environment, so **nothing has been committed**. Review and commit the working tree.

## 3. What was built

| Area | Location | Status |
| :-- | :-- | :-- |
| Build config | `Directory.Build.props`, `Directory.Packages.props`, `global.json`, `*.slnx`, `packages.lock.json` per project | Done (CPM, lock files, NuGetAudit) |
| Contracts | `src/OwaspLab.Contracts` | Done (sealed records, `ISecurityAlertSink`) |
| ServiceDefaults | `src/OwaspLab.ServiceDefaults` | Done (OTel, health, resilience) |
| API + shared domain | `src/OwaspLab.Api/Common` | Done (EF Core + SQLite, seed data, auth stand-in, exception handler, redaction, alerting) |
| A01 IDOR + SSRF | `Slices/A01_BrokenAccessControl` | Done + tested |
| A02 Misconfiguration | `Slices/A02_SecurityMisconfiguration` | Done + tested |
| A03 Supply chain | `Slices/A03_SupplyChainFailures` (+ `plugins.lock.json`) | Done + tested |
| A04 Crypto | `Slices/A04_CryptographicFailures` | Done + tested |
| A05 Injection | `Slices/A05_Injection` | Done + tested |
| A06 Insecure design | `Slices/A06_InsecureDesign` | Done + tested (concurrent coupon race) |
| A07 Authentication | `Slices/A07_AuthenticationFailures` | Done + tested |
| A08 Integrity | `Slices/A08_IntegrityFailures` | Done + tested |
| A09 Logging/alerting | `Slices/A09_LoggingAlerting` | Done + tested |
| A10 Exceptional conditions | `Slices/A10_ExceptionalConditions` | Done + tested |
| Tests | `tests/OwaspLab.SecurityTests` | 51 tests: A01–A10 pairs, safety gate, SSRF on real Kestrel |
| AppHost | `src/OwaspLab.AppHost` | Builds; **never launched** (see 5) |
| Workbook | `requests/owasp-exploits.http`, `requests/sign-webhook.ps1` | Done; main scenarios verified via curl |
| CI | `.github/workflows/ci.yml` | Written; **never run on GitHub** |
| Copilot instructions | `.github/copilot-instructions.md` | Done (spec section 6.3) |
| README | `README.md` | Done |

## 4. Deviations from the spec (decisions made without user input)

1. **Auth stand-in.** Most labs authenticate via the `X-Lab-User: alice|bob|admin` header scheme (`LabHeaderAuthHandler`). Real JWT bearer is used only for A07's hardened profile. Seeded lab passwords: `Alice#Lab2025`, `Bob#Lab2025`, `Admin#Lab2025`.
2. **Fixed lab keys.** The spec says to generate ephemeral signing keys. The A03 publisher key, A08 webhook secret and A09 audit key are fixed lab-only values in `appsettings.Development.json` so that the `.http` file is deterministic. Anything not configured (e.g. the JWT key) falls back to an ephemeral random key.
3. **Safety gate** is evaluated after `builder.Build()` (so `WebApplicationFactory` overrides are visible). Behaviour matches the spec: flag on outside Development throws at startup; vulnerable routes are only mapped in Development with the flag on.
4. **A04** uses `PasswordHasher<Account>` rather than `PasswordHasher<User>`; PII is protected with `IDataProtector` (ephemeral provider).
5. **A08** hardened webhook: the timestamp is part of the signed JSON body, 5-minute window, replay cache keyed by `eventId` (in memory, static). Vulnerable endpoint resolves `$type` through `Type.GetType`.
6. **A10** adds an optional `simulateLimitServiceOutage` request field (to demonstrate fail-open vs fail-closed). Transfer limit is 500.
7. **A01 SSRF** adds a vulnerable-only `/internal/secret-metadata` route (loopback-only) as the SSRF target. The hardened client re-validates IPs at connect time and disables redirects.
8. **A09** uses `Microsoft.Extensions.Compliance.Redaction` via a custom `MarkerRedactor` called explicitly before logging. Do **not** put `[SensitiveData]` on `[LoggerMessage]` parameters: the generator then drops the value from the log message (found and fixed during testing).
9. **xUnit v2** (not v3) is used to avoid `WebApplicationFactory` entry-point issues.
10. `Slices/A04_CryptographicFailures/A04Helpers.cs` is named that way because a `Models.cs` could not be created at the time; consider renaming.
11. Money is stored as integer cents (value converter) so raw SQL arithmetic is exact.

## 5. Known gaps and what is left

**Not verified**
- `dotnet run --project src/OwaspLab.AppHost` has not been launched. It compiles, but Aspire's dashboard and DCP orchestration were not exercised. If it fails to start, run the API directly (see section 2). The AppHost project uses `Aspire.AppHost.Sdk/13.6.5` with ASPIRE010 suppressed. `Aspire.Hosting.AppHost` must **not** be listed in `Directory.Packages.props` (NU1009).
- The GitHub Actions workflow has not run remotely. Check that the vulnerable-package grep matches the output format of your SDK.
- Several `.http` requests are not verified individually (A02 diagnostics/CORS, A04 export, A06 checkout, A07 and A10 calls). They are covered by tests, but exact JSON in the workbook was only spot-checked (A01 SSRF, A03, A05, A08, A09, malformed JSON).
- A08 `$type` request in the `.http` file has a placeholder (`<assembly-qualified-name>`) that must be filled in; the command to obtain it is in the file.

**Possible follow-ups**
- Test speed: the suite takes ~15 s, not the spec's aspirational "under 5 seconds" (each test builds its own factory/DB, and the Kestrel SSRF tests start a real server). Could share factories per class or trim the SSRF DNS cases.
- A06 coupon-race tests rely on real concurrency; they passed repeatedly but should be watched for flakiness in CI.
- Coverage gaps worth adding: more A01 SSRF encodings (IPv6-mapped, decimal/octal IPs), CORS preflight tests for A02, A04 `IDataProtector` round-trip across restarts, and a test that `/internal/secret-metadata` rejects non-loopback callers.
- Replace the header auth stand-in with real ASP.NET Core Identity/JWT across all labs if desired.
- Commit the work, add a `.gitignore` check for `*.db`, `*.db-wal`, `*.db-shm`, and push to enable CI.
- Optional spec polish: Scalar UI links/branding in the README, a screenshot, and a CHANGELOG.

## 6. Troubleshooting notes

- Malformed JSON bodies now return a 400 `ProblemDetails` (previously 500); handled in `GlobalExceptionHandler`.
- The SQLite DB (`owasp-lab.db`) is deleted and recreated on every API start; tests use a temp DB per test.
- Rate-limiter state and the A08 replay cache are per-process; restart the API to reset them.
- Windows PowerShell mangles embedded quotes when passing JSON to `curl.exe`; use `--data-binary @file` or the `.http` file.
