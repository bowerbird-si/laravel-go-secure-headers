# Security headers threat model

The package translates application configuration into HTTP response headers and
shares CSP nonces between each request handler and its response policy.

## Assets and trust boundaries

- Header syntax and policy integrity at the boundary between configuration and
  HTTP response serialization.
- Nonce unpredictability and isolation between requests. Production code always
  uses 16 random bytes from `crypto/rand` (128 bits). Deterministic generators
  are restricted to tests (`secureheaderstest.NonceGenerator` requires a non-nil
  `testing.TB` inside `go test`; `laravelsecureheaders.Config.NonceGenerator` is
  rejected outside `APP_ENV=testing`). Static `CSPDirective.Nonces` configured in
  a policy are constant across responses by design.
- Configuration may come from a file or another input source. `LoadConfigFile`
  opens paths non-blockingly on Unix (`O_NONBLOCK|O_CLOEXEC`) and verifies the
  opened descriptor is a regular file before reading up to 1 MiB. JSON parsing
  limits input bytes (1 MiB) and nesting depth (32 levels), rejects non-UTF-8
  and trailing tokens, and keeps the last value at the first key position for
  duplicate object keys.
- In `net/http`, `SecureHeaders.Middleware` applies headers before `WriteHeader`
  (non-1xx or `101`), `Write`, supported flushes, or normal return; 1xx responses
  (such as `103 Early Hints`) and outer panic-recovery handlers outside the
  middleware remain outside its wrapper. In Laravel for Go,
  `laravelsecureheaders.Middleware` replaces `middleware.SecurityHeaders{}`
  in-place on the global stack and applies headers to the returned `*web.Response`
  (before `web.WrapHandler` runs, so standard handlers that write directly to
  `http.ResponseWriter` must not rely on late nonce generation).

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| Response splitting or smuggling via header values | Reject ASCII control bytes (`< 0x20`, `0x7f`) before trimming, URL filtering, or serialization, including values in disabled sections. Note: Laravel trims raw environment values before passing them to package config. |
| CSP directive dropping, splitting, or keyword injection | Use fixed directive and keyword allowlists, require ASCII printable characters without `;`, `,`, `'`, `"`, or internal whitespace in CSP tokens (trimming surrounding ASCII spaces on schemes and Trusted Types names), reject duplicate CSP directives, and fail closed with `ErrInvalidHash` / `ErrInvalidNonce` on unsupported hash algorithms or malformed base64 hash and nonce entries (including empty or space-only entries). |
| Structured-field injection | Validate feature and endpoint names as lowercase RFC 8941 structured-field keys, reject duplicate Permissions-Policy directives, and validate quoted URLs while rejecting `"`, `\`, whitespace, and control bytes. |
| Accidental long-lived HSTS preload | When HSTS is enabled with `Preload`, require `IncludeSubDomains` and `MaxAge >= 31536000` (one year). |
| Nonce guessing, cross-request reuse, or excessive accumulation | Generate 128 random bits per request nonce via `crypto/rand`, allocate a fresh per-request synchronized `NonceStore` in both middlewares (ignoring any store inherited from a parent server base context in Laravel), and cap stored values per target (default 64). |
| Header suppression via Unicode folding or middleware ordering | Compare response header names using ASCII-only case folding so non-ASCII Unicode fold equivalents cannot suppress real security headers; replace `middleware.SecurityHeaders{}` in-place on `m.Global` so early rejections (such as `TrustHosts` and CORS preflights) receive configured headers. |
| Startup hang on special files (FIFOs) | Open config files with `O_NONBLOCK|O_CLOEXEC` on Unix and verify `Mode().IsRegular()` on the opened descriptor before reading. |

## Fuzzing and residual risks

Fuzz JSON structure and bounds, CSP source boundaries, Permissions-Policy URL
quoting, and control-byte rejection (`FuzzParseConfigJSON`,
`FuzzCSPSerialization`, `FuzzPermissionsPolicyOrigins`,
`FuzzValidateHeaderValue`). Race tests exercise concurrent requests and shared
nonce stores.

Policy choices remain the application's responsibility. Broad sources,
report-only policies, insecure reporting endpoints, and omitted directives can
reduce protection. Miscellaneous string headers permit RFC 9110 obs-text bytes
outside ASCII control bytes. Invalid Permissions-Policy origins and Expect-CT
`report-uri` values without control bytes are omitted during serialization to
match PHP `FILTER_VALIDATE_URL` behavior. Nonces generated after headers are
committed cannot affect that response, and applications must never cache
rendered HTML containing per-request nonces across requests.
