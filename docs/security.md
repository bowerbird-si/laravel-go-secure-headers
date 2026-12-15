# Security

Review the trust boundaries, validation guarantees, nonce isolation rules, and application responsibilities for `laravel-go-secure-headers`.

## Trust boundaries

- **Untrusted or external configuration inputs:** JSON configuration files loaded via `FromFile` / `ParseConfigJSON`, environment variables (`SECURE_HEADERS_*`), and downstream headers already present on HTTP responses.
- **Trusted:** Typed `secureheaders.Config` and `laravelsecureheaders.Config` constructed in application code and the Go standard library `crypto/rand` source.

See the full [threat model](../design/threat-model.md) for the threat matrix, fuzzing coverage, and residual risks.

## What this package enforces

- **Header injection prevention:** Every configured header value, CSP source, structured-field key, origin, reporting URL, and nonce is checked for ASCII control characters (`< 0x20` and `0x7f`) before trimming, URL filtering, or serialization, including inside disabled sections. Any control character fails closed with `ErrHeaderInjection`. Note that Laravel's environment loader trims leading and trailing whitespace on raw `SECURE_HEADERS_*` variables before passing them to package configuration, and miscellaneous string headers permit RFC 9110 obs-text bytes outside ASCII control bytes.
- **CSP directive and keyword isolation:** Directives and quoted keywords are emitted only from fixed allowlists. `Allow`, `ReportTo`, and `ReportURI` tokens require ASCII printable characters and reject `;`, `,`, `'`, `"`, whitespace, and non-ASCII bytes; `Schemes` and `TrustedTypes.Policies` trim surrounding ASCII spaces (matching PHP) and reject internal whitespace, delimiters, quotes, and non-ASCII bytes so Unicode hostnames cannot cause browsers to drop an entire CSP directive. Duplicate CSP directives fail construction with `ErrInvalidConfig`. Unsupported hash algorithms and malformed base64 hash or configured nonce entries (including empty or space-only entries inside a non-empty slice) fail construction with `ErrInvalidHash` or `ErrInvalidNonce`.
- **Structured-field and URL quoting safety:** `Permissions-Policy` feature names and `Reporting-Endpoints` keys are validated as RFC 8941 lowercase keys, and duplicate `Permissions-Policy` directives fail construction. Quoted URLs reject quotes, backslashes, whitespace, control characters, and malformed hosts. Invalid `Permissions-Policy` origins and `Expect-CT` `report-uri` values without control characters are omitted during serialization (matching PHP `FILTER_VALIDATE_URL`); invalid `Reporting-Endpoints` URLs fail construction with `ErrInvalidURL`.
- **HSTS preload guardrails:** When `HSTS.Enable` and `HSTS.Preload` are both true, `IncludeSubDomains: true` and `MaxAge >= 31536000` (one year) are required, returning `ErrInvalidHSTSPreload` otherwise.
- **128-bit request-scoped nonces:** Production nonces always read 16 random bytes from `crypto/rand` encoded as 24 characters of standard base64. Both middlewares allocate a fresh, mutex-protected `*secureheaders.NonceStore` per request (capped at `MaxNonces`, default 64 per target); `laravelsecureheaders.Middleware` binds reuse to the active request lifecycle rather than `X-Request-Id` and never inherits an external store from a server base context. Deterministic generators are restricted to tests (`secureheaderstest.NonceGenerator` requires a non-nil `testing.TB` inside `go test`; `laravelsecureheaders.Config.NonceGenerator` fails startup outside `APP_ENV=testing`). Static `CSPDirective.Nonces` entries configured directly in a policy remain constant across responses.
- **ASCII-only header matching, non-clobbering defaults, and stack position:** `Apply` compares header names using ASCII case folding only (so non-ASCII Unicode fold equivalents cannot suppress real security headers), preserves application-set headers by default (`OverwriteExisting: false`), and strips `Server` and `X-Powered-By` when their configured values are empty and removal flags are enabled. `laravelsecureheaders.New()` replaces `middleware.SecurityHeaders{}` in-place on `m.Global` so early rejections (such as `TrustHosts` and CORS preflights) still receive configured headers. Note that in `net/http`, `103 Early Hints` responses and outer panic-recovery handlers outside the middleware run outside its header hook, and in Laravel, `web.WrapHandler` runs after middleware inspects `*web.Response`.
- **Bounded, non-blocking config loading:** `LoadConfigFile` opens paths with `O_NONBLOCK|O_CLOEXEC` on Unix and verifies the opened descriptor is a regular file (rejecting FIFOs and directories without blocking). `ParseConfigJSON` enforces a 1 MiB byte cap, a 32-level nesting cap, valid UTF-8, single JSON value checks, and last-value-at-first-position key decoding.
- **Native Go fuzz targets:** Four fuzz targets (`FuzzParseConfigJSON`, `FuzzCSPSerialization`, `FuzzPermissionsPolicyOrigins`, `FuzzValidateHeaderValue`) verify no panics, no control-byte leaks, and no delimiter injection across serialized headers.

## What your application must still do

- **Choose an appropriate policy:** This package serializes the policy you configure. Overly broad CSP directives (`'unsafe-inline'`, `*`), report-only mode, or permissive `Permissions-Policy` wildcards reduce browser enforcement.
- **Do not cache nonce-bearing HTML across requests:** A CSP nonce must be fresh for every response. Never store rendered HTML containing `csp_nonce()` output in a shared HTTP or page cache.
- **Enable HSTS only over working HTTPS:** Verify TLS on the apex domain and every subdomain before enabling `HSTS.IncludeSubDomains` and `HSTS.Preload`.
- **Check reverse proxy headers:** Upstream load balancers or proxies may add `Server` or alter headers after your Go application responds; configure them alongside this middleware.

## Reporting a vulnerability

Report security issues privately through GitHub's private vulnerability reporting as described in [SECURITY.md](../SECURITY.md).
