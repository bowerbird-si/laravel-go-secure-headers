# Security

Review the trust boundaries, validation guarantees, nonce isolation rules, and application responsibilities for `laravel-go-secure-headers`.

## Trust boundaries

- **Untrusted or external configuration inputs:** JSON configuration files loaded via `FromFile` / `ParseConfigJSON`, environment variables (`SECURE_HEADERS_*`), and downstream headers already present on HTTP responses.
- **Trusted:** Typed `secureheaders.Config` and `laravelsecureheaders.Config` constructed in application code and the Go standard library `crypto/rand` source.

See the full [threat model](../design/threat-model.md) for the threat matrix, fuzzing coverage, and residual risks.

## What this package enforces

- **Header injection prevention:** Every configured header value, CSP source, structured-field key, origin, reporting URL, and nonce is checked for ASCII control characters (`< 0x20` and `0x7f`) before trimming, URL filtering, or serialization, including inside disabled sections. Any control character fails closed with `ErrHeaderInjection`.
- **CSP directive and keyword isolation:** Directives and quoted keywords are emitted only from fixed allowlists. Individual `Allow`, `Schemes`, `ReportTo`, `ReportURI`, and `TrustedTypes.Policies` tokens reject `;`, `,`, `'`, `"`, and whitespace so one entry cannot inject new directives or keywords. Base64 nonces and hashes are validated strictly before quoting.
- **Structured-field and URL quoting safety:** `Permissions-Policy` feature names and `Reporting-Endpoints` keys are validated as RFC 8941 lowercase keys. Quoted URLs reject quotes, backslashes, whitespace, control characters, and malformed hosts.
- **HSTS preload guardrails:** Enabling `HSTS.Preload` requires `IncludeSubDomains: true` and `MaxAge >= 31536000` (one year), preventing accidental misconfigured preload headers.
- **128-bit request-scoped nonces:** Production nonces use 16 random bytes from `crypto/rand` encoded as 24 characters of standard base64. Each HTTP request receives an isolated, mutex-protected `*secureheaders.NonceStore` capped at `MaxNonces` (default 64) per target. Custom `NonceGenerator` hooks are refused by `laravelsecureheaders` outside `APP_ENV=testing`.
- **Non-clobbering header application and server stripping:** `Apply` and the middleware preserve application-set headers by default (`OverwriteExisting: false`) while stripping `Server` and `X-Powered-By` when their configured values are empty and removal flags are enabled.
- **Bounded JSON config loading:** `ParseConfigJSON` and `LoadConfigFile` enforce a 1 MiB byte cap, a 32-level nesting cap, valid UTF-8, single JSON value checks, and regular-file verification.
- **Native Go fuzz targets:** Four fuzz targets (`FuzzParseConfigJSON`, `FuzzCSPSerialization`, `FuzzPermissionsPolicyOrigins`, `FuzzValidateHeaderValue`) verify no panics, no control-byte leaks, and no delimiter injection across serialized headers.

## What your application must still do

- **Choose an appropriate policy:** This package serializes the policy you configure. Overly broad CSP directives (`'unsafe-inline'`, `*`), report-only mode, or permissive `Permissions-Policy` wildcards reduce browser enforcement.
- **Do not cache nonce-bearing HTML across requests:** A CSP nonce must be fresh for every response. Never store rendered HTML containing `csp_nonce()` output in a shared HTTP or page cache.
- **Enable HSTS only over working HTTPS:** Verify TLS on the apex domain and every subdomain before enabling `HSTS.IncludeSubDomains` and `HSTS.Preload`.
- **Check reverse proxy headers:** Upstream load balancers or proxies may add `Server` or alter headers after your Go application responds; configure them alongside this middleware.

## Reporting a vulnerability

Report security issues privately through GitHub's private vulnerability reporting as described in [SECURITY.md](../SECURITY.md).
