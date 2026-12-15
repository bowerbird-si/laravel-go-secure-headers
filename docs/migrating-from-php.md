# Migrating from PHP

Map `bepsvpt/secure-headers` 9.1.1 PHP config keys, builders, middleware, and Blade helpers to `laravel-go-secure-headers`, including every deliberate difference.

## Concept and API mapping

| PHP (`bepsvpt/secure-headers` 9.1.1) | Go (`laravel-go-secure-headers`) |
| --- | --- |
| `config/secure-headers.php` | `secureheaders.DefaultConfig()`, `SECURE_HEADERS_*` env vars, or JSON via `FromFile` / `FromJSON` |
| `new SecureHeaders($config)` | `secureheaders.New(cfg)` |
| `SecureHeaders::fromFile($path)` | `secureheaders.FromFile(path)` (JSON config, bounded to 1 MiB) |
| `$sh->headers()` | `policy.Headers()` or `policy.HeaderMap()` |
| `$sh->send()` | `policy.Apply(header, store)` or `policy.Middleware(next)` |
| `SecureHeaders::nonce('script')` | `secureheaders.Nonce(ctx)` / `laravelsecureheaders.Nonce(r)` |
| `SecureHeaders::removeNonce($target, $nonce)` | `secureheaders.RemoveNonce(ctx, target, nonce)` / `ClearNonces(ctx)` |
| `csp_nonce('style')` | `laravelsecureheaders.CSPNonce(r, "style")`, `{{ csp_nonce "style" }}` (`html/template`), `{{ csp_nonce('style') }}` or `@cspNonce('style')` (Goblade) |
| `SecureHeadersMiddleware` | `laravelsecureheaders.Middleware{}` (Laravel) or `policy.Middleware(next)` (`net/http`) |
| `SecureHeadersServiceProvider` | `laravelsecureheaders.New(...)` |

## Before and after

PHP (`config/secure-headers.php` + Blade):

```php
// config/secure-headers.php
'x-frame-options' => 'deny',
'hsts' => [
    'enable' => true,
    'max-age' => 31536000,
    'include-sub-domains' => true,
    'preload' => true,
],

// view.blade.php
<script nonce="{{ csp_nonce('script') }}"></script>
```

Go (`laravelsecureheaders` + `bladesecureheaders`):

```go
laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
	cfg.Policy.XFrameOptions = "deny"
	cfg.Policy.HSTS = secureheaders.HSTSConfig{
		Enable:            true,
		MaxAge:            31536000,
		IncludeSubDomains: true,
		Preload:           true,
	}
})
```

```html
<script nonce="{{ csp_nonce('script') }}"></script>
```

## Deliberate differences from PHP

Each item below matches a `diverged` row in `parity.toml` or a Go-specific validation rule:

1. **`SecureHeaders::send()` (`headers.send`):** Go has no process-global `header()` SAPI. Apply headers to an HTTP response via `policy.Apply(header, store)`, `policy.Middleware(next)`, or `laravelsecureheaders.Middleware`.
2. **`"0"` values and `X-XSS-Protection: 0` (`header.x_xss_protection`):** For string headers, CSP `allow` entries, and NEL `report-to`, Go omits only `""` and emits `"0"` verbatim (for example, `X-XSS-Protection: 0` and NEL `report-to: "0"`), whereas PHP's `array_filter()` / `empty()` drops `"0"` as falsy.
3. **Fail-closed CSP hashes and nonces (`csp.hashes`, `csp.nonces`):** Unsupported hash algorithms and malformed base64 hash or configured nonce entries (including empty or space-only elements inside a non-empty slice) fail construction with `ErrInvalidHash` or `ErrInvalidNonce` instead of being silently dropped. Empty slices are allowed. Configured `script-src` / `style-src` nonces are retained alongside request-generated nonces.
4. **HSTS preload validation (`hsts.policy`):** Enabling `HSTS.Preload` requires `HSTS.IncludeSubDomains = true` and `HSTS.MaxAge >= 31536000`. Non-compliant preload configurations return `secureheaders.ErrInvalidHSTSPreload`.
5. **Typed NEL schema (`nel.policy`):** NEL serializes the full five-key snake_case JSON object with preserved zero fractions (`0.0`, `1.0`), applies defaults to sparse JSON inputs, validates ranges and UTF-8, and omits NEL only when `report-to` is `""`.
6. **Middleware precedence and server header removal (`middleware.apply_headers`):** `Apply` and the middleware preserve application-set response headers by default (`OverwriteExisting = false`) instead of overwriting them, and strip `Server` and `X-Powered-By` when their configured values are empty and removal flags are enabled.
7. **Explicit package registration (`provider.register_and_boot`):** Go has no Composer package auto-discovery; register `laravelsecureheaders.New()` in `laravel.Options.Packages`, which replaces `middleware.SecurityHeaders{}` in-place on the global stack by default.
8. **No `vendor:publish` PHP config (`provider.publish_config`):** Configure `laravelsecureheaders.Config` via `SECURE_HEADERS_*` environment variables, a bounded JSON config file (`SECURE_HEADERS_CONFIG_FILE`), or Go callbacks in `laravelsecureheaders.New(...)`.
9. **No Lumen bootstrap (`provider.lumen_support`):** Laravel for Go has one application model; `laravelsecureheaders.Package` registers directly in `laravel.Options.Packages`.
10. **Strict config validation and 128-bit request-scoped nonces:** Validation rejects ASCII control bytes, non-ASCII or delimiter-bearing CSP tokens, duplicate CSP or Permissions-Policy directives, and malformed structured-field keys or reporting URLs. Request nonces use 16 bytes (128 bits) from `crypto/rand` in a per-request `context.Context` store.

## Migration traps

- **Existing `middleware.SecurityHeaders{}`:** When `AttachGlobal` is `true` (default), `laravelsecureheaders.New()` automatically removes `go.laravel.com/middleware.SecurityHeaders{}` so built-in `X-Frame-Options: SAMEORIGIN` does not conflict with your policy. If you set `AttachGlobal = false`, remove `middleware.SecurityHeaders{}` yourself before attaching `laravelsecureheaders.Middleware{}` on specific routes.
- **Invalid CSP tokens:** Strings containing `;`, `,`, `'`, `"`, whitespace, or control bytes in `Allow`, `Schemes`, `ReportTo`, `ReportURI`, or `TrustedTypes.Policies` return `ErrInvalidConfig` or `ErrHeaderInjection` at startup instead of being written verbatim.
