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

Each item below matches a `diverged` row in `parity.toml` or a Go-specific middleware default:

1. **`SecureHeaders::send()` (`headers.send`):** Go has no process-global `header()` SAPI. Apply headers to an HTTP response via `policy.Apply(header, store)`, `policy.Middleware(next)`, or `laravelsecureheaders.Middleware`.
2. **`X-XSS-Protection: 0` (`header.x_xss_protection`):** Setting `XXSSProtection: "0"` emits `X-XSS-Protection: 0`. Only an empty string `""` omits a header.
3. **HSTS preload validation (`hsts.policy`):** Enabling `HSTS.Preload` requires `HSTS.IncludeSubDomains = true` and `HSTS.MaxAge >= 31536000`. Non-compliant preload configurations return `secureheaders.ErrInvalidHSTSPreload`.
4. **No `vendor:publish` PHP config (`provider.publish_config`):** Configure `laravelsecureheaders.Config` via `SECURE_HEADERS_*` environment variables, a JSON config file (`SECURE_HEADERS_CONFIG_FILE`), or Go callbacks in `laravelsecureheaders.New(...)`.
5. **No Lumen bootstrap (`provider.lumen_support`):** Laravel for Go has one application model; `laravelsecureheaders.Package` registers directly in `laravel.Options.Packages`.
6. **Preserving app-set headers:** `Apply` and the middleware preserve response headers already set by a handler unless `Config.OverwriteExisting = true`.
7. **Server header removal:** `RemoveServerHeader` and `RemoveXPoweredBy` default to `true`, removing `Server` and `X-Powered-By` when their configured values are empty.
8. **Request-scoped 128-bit nonces:** Nonces are isolated per request via `context.Context` rather than a process-global static array, and use 16 bytes (128 bits) from `crypto/rand`.

## Migration traps

- **Existing `middleware.SecurityHeaders{}`:** When `AttachGlobal` is `true` (default), `laravelsecureheaders.New()` automatically removes `go.laravel.com/middleware.SecurityHeaders{}` so built-in `X-Frame-Options: SAMEORIGIN` does not conflict with your policy. If you set `AttachGlobal = false`, remove `middleware.SecurityHeaders{}` yourself before attaching `laravelsecureheaders.Middleware{}` on specific routes.
- **Invalid CSP tokens:** Strings containing `;`, `,`, `'`, `"`, whitespace, or control bytes in `Allow`, `Schemes`, `ReportTo`, `ReportURI`, or `TrustedTypes.Policies` return `ErrInvalidConfig` or `ErrHeaderInjection` at startup instead of being written verbatim.
