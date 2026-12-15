# Configuration

Configure `laravel-go-secure-headers` with typed Go structs, PHP-shaped JSON files, or `SECURE_HEADERS_*` environment variables, with startup validation.

## Configuration order in Laravel for Go

`laravelsecureheaders.New(configure...)` builds the final `laravelsecureheaders.Config` in this order:

1. Start from `laravelsecureheaders.DefaultConfig()` (which wraps `secureheaders.DefaultConfig()`, sets `AttachGlobal = true`, and sets `MaxNonces = 64`).
2. If `SECURE_HEADERS_CONFIG_FILE` is set, read that regular JSON file (bounded to 1 MiB) via `secureheaders.LoadConfigFile` and replace `cfg.Policy`.
3. Apply scalar `SECURE_HEADERS_*` environment variables on top of `cfg.Policy` and `cfg.AttachGlobal`.
4. Run each `configure` callback passed to `laravelsecureheaders.New(...)` in order.
5. Validate the resulting policy via `secureheaders.New(cfg.Policy)`. Any invalid setting or malformed environment variable stops application startup.

## Default header values

`secureheaders.DefaultConfig()` produces the nine default headers of `bepsvpt/secure-headers` 9.1.1:

| Header | Default value | Config field |
| --- | --- | --- |
| `Permissions-Policy` | 36 directives (`self` for 31, `*` for 5) | `PermissionsPolicy` |
| `X-Content-Type-Options` | `nosniff` | `XContentTypeOptions` |
| `X-Download-Options` | `noopen` | `XDownloadOptions` |
| `X-Frame-Options` | `sameorigin` | `XFrameOptions` |
| `X-Permitted-Cross-Domain-Policies` | `none` | `XPermittedCrossDomainPolicies` |
| `Referrer-Policy` | `no-referrer` | `ReferrerPolicy` |
| `Cross-Origin-Embedder-Policy` | `unsafe-none` | `CrossOriginEmbedderPolicy` |
| `Cross-Origin-Opener-Policy` | `unsafe-none` | `CrossOriginOpenerPolicy` |
| `Cross-Origin-Resource-Policy` | `cross-origin` | `CrossOriginResourcePolicy` |

Headers disabled or empty by default: `Server`, `X-Powered-By`, `X-DNS-Prefetch-Control`, `X-XSS-Protection`, `Strict-Transport-Security`, `Expect-CT`, `Clear-Site-Data`, `Reporting-Endpoints`, `NEL`, and `Content-Security-Policy` (enabled, but omitted until at least one directive or request nonce is present).

Setting any string header field to `""` omits that header.

## Application and server header options

| Field | Default | Effect |
| --- | --- | --- |
| `RemoveServerHeader` | `true` | Deletes any `Server` header on the response when `Config.Server` is `""`. |
| `RemoveXPoweredBy` | `true` | Deletes any `X-Powered-By` header on the response when `Config.XPoweredBy` is `""`. |
| `OverwriteExisting` | `false` | When `false`, preserves headers already set by the route handler or inner middleware. Set to `true` to replace existing headers. |
| `AttachGlobal` | `true` | Installs `laravelsecureheaders.Middleware{}` on `m.Global` and removes `middleware.SecurityHeaders{}`. |
| `MaxNonces` | `64` | Maximum nonces per request per target (`script` or `style`). Zero disables nonce generation; negative values select the default of 64. |
| `NonceGenerator` | `nil` | Custom base64 nonce generator for deterministic tests. Rejected outside `APP_ENV=testing`. |

## Environment variables

Booleans accept `true`, `false`, `1`, `0`, `on`, `off`, `yes`, or `no` (case-insensitive). Invalid values fail startup.

| Variable | Target field |
| --- | --- |
| `SECURE_HEADERS_CONFIG_FILE` | Base JSON policy file (regular file, max 1 MiB) |
| `SECURE_HEADERS_SERVER` | `Policy.Server` |
| `SECURE_HEADERS_X_CONTENT_TYPE_OPTIONS` | `Policy.XContentTypeOptions` |
| `SECURE_HEADERS_X_DNS_PREFETCH_CONTROL` | `Policy.XDNSPrefetchControl` |
| `SECURE_HEADERS_X_DOWNLOAD_OPTIONS` | `Policy.XDownloadOptions` |
| `SECURE_HEADERS_X_FRAME_OPTIONS` | `Policy.XFrameOptions` |
| `SECURE_HEADERS_X_PERMITTED_CROSS_DOMAIN_POLICIES` | `Policy.XPermittedCrossDomainPolicies` |
| `SECURE_HEADERS_X_POWERED_BY` | `Policy.XPoweredBy` |
| `SECURE_HEADERS_X_XSS_PROTECTION` | `Policy.XXSSProtection` |
| `SECURE_HEADERS_REFERRER_POLICY` | `Policy.ReferrerPolicy` |
| `SECURE_HEADERS_COEP` | `Policy.CrossOriginEmbedderPolicy` |
| `SECURE_HEADERS_COOP` | `Policy.CrossOriginOpenerPolicy` |
| `SECURE_HEADERS_CORP` | `Policy.CrossOriginResourcePolicy` |
| `SECURE_HEADERS_REMOVE_SERVER_HEADER` | `Policy.RemoveServerHeader` |
| `SECURE_HEADERS_REMOVE_X_POWERED_BY` | `Policy.RemoveXPoweredBy` |
| `SECURE_HEADERS_OVERWRITE_EXISTING` | `Policy.OverwriteExisting` |
| `SECURE_HEADERS_HSTS_ENABLE` | `Policy.HSTS.Enable` |
| `SECURE_HEADERS_HSTS_MAX_AGE` | `Policy.HSTS.MaxAge` (whole seconds) |
| `SECURE_HEADERS_HSTS_INCLUDE_SUB_DOMAINS` | `Policy.HSTS.IncludeSubDomains` |
| `SECURE_HEADERS_HSTS_PRELOAD` | `Policy.HSTS.Preload` |
| `SECURE_HEADERS_CSP_ENABLE` | `Policy.CSP.Enable` |
| `SECURE_HEADERS_CSP_REPORT_ONLY` | `Policy.CSP.ReportOnly` |
| `SECURE_HEADERS_PERMISSIONS_POLICY_ENABLE` | `Policy.PermissionsPolicy.Enable` |
| `SECURE_HEADERS_CLEAR_SITE_DATA_ENABLE` | `Policy.ClearSiteData.Enable` |
| `SECURE_HEADERS_ATTACH_GLOBAL` | `Config.AttachGlobal` |

## Loading a JSON configuration file

`secureheaders.FromFile(path)` and `secureheaders.FromJSON(data)` decode PHP-shaped JSON objects, including `null` to disable string headers, legacy `x-power-by` fallback when `x-powered-by` is unset or `null`, and empty JSON arrays `[]` for empty PHP associative arrays:

```json
{
  "x-frame-options": "deny",
  "referrer-policy": "strict-origin-when-cross-origin",
  "hsts": {
    "enable": true,
    "max-age": 31536000,
    "include-sub-domains": true,
    "preload": true
  },
  "csp": {
    "enable": true,
    "default-src": { "self": true },
    "object-src": { "none": true }
  }
}
```

## Sentinel errors

`secureheaders.Error` wraps one of these sentinel errors for `errors.Is` matching:

- `secureheaders.ErrInvalidConfig` — invalid policy, non-ASCII or delimiter-bearing CSP token, duplicate directive, invalid structured-field key, or missing/non-regular config file.
- `secureheaders.ErrHeaderInjection` — ASCII control character (`< 0x20` or `0x7f`) found in any header or config field.
- `secureheaders.ErrInvalidHSTSPreload` — `HSTS.Preload` enabled without `IncludeSubDomains` or with `MaxAge < 31536000`.
- `secureheaders.ErrInvalidNonce` — invalid nonce target, malformed configured base64 nonce (including empty or space-only entries), missing request store, or per-target nonce limit reached.
- `secureheaders.ErrInvalidHash` — unsupported CSP hash algorithm (only `sha256`, `sha384`, `sha512`) or malformed base64 hash value (including empty or space-only entries).
- `secureheaders.ErrInvalidURL` — invalid `Reporting-Endpoints` URL.
- `secureheaders.ErrInvalidJSON` — malformed JSON, non-UTF-8 input, trailing tokens, nesting beyond 32 levels, or payload over 1 MiB.

Notes on filtering vs rejection: invalid `Permissions-Policy` origins and invalid `Expect-CT` `report-uri` values that contain no control characters are omitted during header serialization (matching PHP `FILTER_VALIDATE_URL`); any control character still fails construction with `ErrHeaderInjection`. Use `cfg.CSP.SetDirective(...)` or `cfg.PermissionsPolicy.SetDirective(...)` when replacing an existing directive on `DefaultConfig()` to avoid duplicate directive errors.
