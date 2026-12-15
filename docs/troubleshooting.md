# Troubleshooting

Diagnose startup validation errors, missing request nonces, header precedence conflicts, and deterministic testing issues.

## Startup fails with `ErrInvalidHSTSPreload`

- **Symptom:** `secureheaders.New` or `laravel.New` returns `secureheaders: hsts: HSTS preload requires include-sub-domains and max-age of at least 31536000`.
- **Cause:** `HSTS.Enable` and `HSTS.Preload` are `true`, but either `HSTS.IncludeSubDomains` is `false` or `HSTS.MaxAge` is less than `31536000` (one year).
- **Fix:** Set `IncludeSubDomains: true` and `MaxAge: 31536000` (or higher), or leave `Preload: false` until your domain and all subdomains are ready for HSTS preloading.

## Startup fails with `ErrHeaderInjection` or `ErrInvalidConfig`

- **Symptom:** Application boot fails when loading `Config` or `SECURE_HEADERS_CONFIG_FILE`.
- **Cause:** A configured header value contains an ASCII control character (`\r`, `\n`, `\x00`, `\t`, or `0x7f`), a CSP token contains `;`, `,`, whitespace, or quotes, a structured-field key is uppercase or invalid, or a reporting URL is malformed.
- **Fix:** Inspect the field name reported in the error (`Error.Field`) and pass clean single tokens per slice element (for example, split multiple origins into separate elements of `CSPDirective.Allow` rather than space-separating them in one string).

## `csp_nonce()` returns `no request nonce store`

- **Symptom:** Calling `laravelsecureheaders.CSPNonce(r)` or `{{ csp_nonce() }}` in a template fails with `secureheaders: nonce: invalid CSP nonce: no request nonce store`.
- **Cause:** The request did not pass through `laravelsecureheaders.Middleware` (or `secureheaders.Middleware`), or a standalone Goblade render did not attach a store via `goblade.WithContext(secureheaders.WithNonceStore(ctx, store))`.
- **Fix:** Ensure `laravelsecureheaders.New()` is registered with `AttachGlobal: true` (or attach `laravelsecureheaders.Middleware{}` on the route), and pass `r` to `blade.View(r, ...)`.

## Nonce in HTML does not appear in `Content-Security-Policy`

- **Symptom:** The rendered HTML contains `<script nonce="...">`, but the response header is missing that nonce or omits `Content-Security-Policy`.
- **Cause:** Either `CSP.Enable` is `false`, `script-src` (or `style-src`) has `None: true` (which short-circuits to `'none'`), the handler set its own `Content-Security-Policy` header while `OverwriteExisting` is `false`, or in `net/http` the nonce was generated after `w.WriteHeader` / `w.Write`.
- **Fix:** Enable `CSP.Enable`, remove `None: true` from `script-src`/`style-src`, generate all nonces before writing response headers, and do not set a conflicting `Content-Security-Policy` header on the same response.

## `NonceGenerator` rejected at startup

- **Symptom:** `laravel.New` fails with `NonceGenerator requires APP_ENV=testing`.
- **Cause:** A deterministic `NonceGenerator` test hook was configured outside `APP_ENV=testing`.
- **Fix:** Leave `NonceGenerator` nil in production and local environments so `crypto/rand` generates 128-bit random nonces, and set `NonceGenerator` only in tests running under `APP_ENV=testing`.

## Configured `X-Frame-Options` is ignored or shows `SAMEORIGIN`

- **Symptom:** Disabling `XFrameOptions` (`""`) or setting `deny` still returns `X-Frame-Options: SAMEORIGIN`.
- **Cause:** `AttachGlobal` was set to `false` without removing `go.laravel.com/middleware.SecurityHeaders{}` from the global middleware stack.
- **Fix:** Keep `AttachGlobal: true`, or remove `middleware.SecurityHeaders{}` in `laravel.Options.Middleware` before attaching `laravelsecureheaders.Middleware{}`.
