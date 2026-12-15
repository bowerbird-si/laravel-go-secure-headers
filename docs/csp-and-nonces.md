# CSP and nonces

Build Content Security Policies with typed directives, hashes, report-only mode, and request-scoped 128-bit cryptographic nonces for Go handlers and views.

## Directive structure and ordering

`CSPConfig` supports all 21 fetch, document, and navigation directives (`base-uri`, `child-src`, `connect-src`, `default-src`, `fenced-frame-src`, `font-src`, `form-action`, `frame-ancestors`, `frame-src`, `img-src`, `manifest-src`, `media-src`, `object-src`, `prefetch-src`, `script-src`, `script-src-attr`, `script-src-elem`, `style-src`, `style-src-attr`, `style-src-elem`, `worker-src`) plus `sandbox`, `require-trusted-types-for`, `trusted-types`, `block-all-mixed-content`, `upgrade-insecure-requests`, `report-to`, and `report-uri`.

Within a directive:

- Setting `None: true` emits `'none'` and ignores every other source, including request nonces.
- Otherwise, sources serialize in this order: quoted keywords (`'self'`, `'unsafe-inline'`, `'unsafe-eval'`, `'wasm-unsafe-eval'`, `'unsafe-hashes'`, `'strict-dynamic'`, `'report-sample'`, `'unsafe-allow-redirects'`), normalized schemes (`https:`, `data:`), valid base64 hashes (`'sha256-...'`, `'sha384-...'`, `'sha512-...'`), valid base64 nonces (`'nonce-...'`), and `Allow` origins.
- Set `CSP.ReportOnly = true` to emit `Content-Security-Policy-Report-Only` instead of `Content-Security-Policy`.

## Per-request CSP nonces

Unlike PHP's static `SecureHeaders::$nonces` array, Go handles concurrent requests in one process. Nonces are stored in a request-local, mutex-protected `*secureheaders.NonceStore` attached to `r.Context()` by `secureheaders.Middleware` or `laravelsecureheaders.Middleware`.

Each nonce call reads 16 random bytes from `crypto/rand` (128 bits of entropy) and encodes them as 24 characters of standard base64.

- Only `"script"` (`secureheaders.NonceTargetScript`) and `"style"` (`secureheaders.NonceTargetStyle`) targets are accepted.
- Calling `Nonce` without a target defaults to `"script"`.
- Nonces must be generated before the response headers are committed (for `net/http`, before `WriteHeader` or `Write`; in Laravel for Go, inside handlers or rendered views).
- Per-target nonces are capped at 64 per request by default (`MaxNonces`) to bound header size.

## Using nonces in handlers, native templates, and Goblade

In a Go handler:

```go
scriptNonce, err := laravelsecureheaders.CSPNonce(r, "script")
styleNonce, err := laravelsecureheaders.CSPNonce(r, "style")
```

In Laravel's native `html/template` views (registered automatically by `laravelsecureheaders.New()`):

```html
<script nonce="{{ csp_nonce }}"></script>
<style nonce="{{ csp_nonce "style" }}"></style>
```

In Goblade views (when `bladesecureheaders.LaravelOptions()` is installed on `blade.Package`):

```html
<script nonce="{{ csp_nonce() }}"></script>
<script nonce="{{ csp_nonce('script') }}"></script>
<style nonce="{{ csp_nonce('style') }}"></style>
<script nonce="@cspNonce('script')"></script>
```

Every nonce generated during template rendering is appended to `script-src` or `style-src` in `Content-Security-Policy` (or `Content-Security-Policy-Report-Only` when `ReportOnly` is enabled), provided `CSP.Enable` is `true`, the target directive does not have `None: true`, and the handler has not already set its own CSP header while `OverwriteExisting` is `false`.

For deterministic tests outside Laravel, use `secureheaderstest.NonceGenerator(t, fn)` (which requires a `testing.TB` inside `go test`). Production code always uses `crypto/rand`. Static `CSPDirective.Nonces` values configured in a policy remain constant across responses; use per-request nonces for inline scripts and styles.

## Removing or clearing nonces

To mirror PHP's `SecureHeaders::removeNonce($target, $nonce)`:

```go
// Remove one script nonce from the current request.
_ = laravelsecureheaders.RemoveNonce(r, secureheaders.NonceTargetScript, scriptNonce)

// Remove all style nonces from the current request.
_ = laravelsecureheaders.RemoveNonce(r, secureheaders.NonceTargetStyle, "")

// Remove all script and style nonces from the current request.
laravelsecureheaders.ClearNonces(r)
```
