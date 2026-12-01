# OWASP Top 10:2025 — Exploit & Harden Security Lab (.NET 10)

A hands-on, code-level lab covering **all ten OWASP Top 10:2025 risks** in ASP.NET Core. Every risk ships with:

- a deliberately **vulnerable** implementation (`/api/vulnerable/...`),
- a **hardened** implementation of the same feature (`/api/hardened/...`),
- **paired automated tests** proving the exploit works on one and is blocked on the other.

> **Local use only.** The vulnerable endpoints are mapped only when the environment is `Development` **and** `SecurityLab:EnableVulnerableEndpoints` is `true`. Enabling the flag in any other environment makes startup fail. All keys and passwords in this repo are lab-only demo values, not real secrets.

## Quickstart

```powershell
dotnet test
dotnet run --project src/OwaspLab.AppHost
```

No Docker or SQL Server is required: the lab uses a local SQLite file that is recreated on every start. You can also run only the API (`dotnet run --project src/OwaspLab.Api --launch-profile http`), open the Scalar UI at `http://localhost:5000/scalar/v1`, and replay the exploits from [`requests/owasp-exploits.http`](requests/owasp-exploits.http).

Requires the .NET 10 SDK (`global.json` pins 10.0.x).

## Coverage

| OWASP 2025 | Category | Exploit (vulnerable) | Defense (hardened) |
| :-- | :-- | :-- | :-- |
| A01 | Broken Access Control (incl. SSRF) | Cross-tenant invoice read (IDOR); SSRF to internal/loopback metadata | Ownership + tenant checks; https-only, public-IP-only fetch with DNS re-validation at connect time, no redirects |
| A02 | Security Misconfiguration | Reflected CORS origin with credentials, no security headers, open diagnostics | Strict CORS allowlist, hardened headers, locked-down diagnostics |
| A03 | Software Supply Chain Failures | Tampered rule pack applied unverified | Lockfile-pinned SHA-256 digest + publisher HMAC signature + allowed source; Central Package Management and lock files |
| A04 | Cryptographic Failures | Unsalted SHA-256 passwords, plaintext PII | `PasswordHasher<T>` (PBKDF2), `IDataProtector` for PII |
| A05 | Injection | Raw SQL concatenation (`FromSqlRaw`) | Parameterised, owner-scoped queries |
| A06 | Insecure Design | Client-supplied price; concurrent coupon double-spend | Server-side pricing; atomic single-use redemption |
| A07 | Authentication Failures | `alg:none`/expired/wrong-key JWTs accepted; user enumeration; no throttling | Strict JWT validation (HS256, issuer, audience, expiry); uniform errors; rate limiting |
| A08 | Software or Data Integrity Failures | Unsigned webhook; `$type` polymorphic deserialization | HMAC-SHA256 signature, timestamp window, replay protection, strict closed contract |
| A09 | Security Logging & Alerting Failures | CRLF log forging, secrets in logs, silent attacks | Structured logging, CRLF sanitising, redaction, threshold alerting |
| A10 | Mishandling of Exceptional Conditions | Fail-open limit check, leaked stack trace, half-applied transfer | Fail-closed, transactional rollback, RFC 9457 `ProblemDetails` |

## Layout

```
src/OwaspLab.Api              Minimal API; one vertical slice per risk under Slices/A0x_*
src/OwaspLab.Contracts        Immutable DTO records
src/OwaspLab.ServiceDefaults  OpenTelemetry, health checks, resilience
src/OwaspLab.AppHost          .NET Aspire host
tests/OwaspLab.SecurityTests  xUnit + WebApplicationFactory exploit/defense tests
requests/                     .http exploit workbook and webhook signing helper
docs/                         Implementation status and hand-off notes
```

## Authentication in the lab

To keep each exploit focused, requests are authenticated with a stand-in header: `X-Lab-User: alice | bob | admin`. The A07 lab uses real JWT bearer authentication on its own endpoints.

## Disclaimer

For education and authorised testing only. Do not deploy the vulnerable profile anywhere reachable by others.