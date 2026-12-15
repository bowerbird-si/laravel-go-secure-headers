# Cookbook

Task-oriented recipes for configuring hardened headers, Goblade CSP nonces, route-level policy overrides, server header stripping, and `net/http` middleware.

Every recipe below is compiled and tested in `laravelsecureheaders/cookbook_test.go`, `bladesecureheaders/blade_test.go`, or `example_test.go`.

## Hardened Laravel app with HSTS preload and CSP

**Goal:** Enable HSTS preload, strict framing, and a baseline Content Security Policy across every route.

**Setup:** Register `laravelsecureheaders.New(...)` in `laravel.Options.Packages`.

```go
app, err := laravel.New(laravel.Options{
	Packages: []laravel.Package{
		laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
			cfg.Policy.XFrameOptions = "deny"
			cfg.Policy.ReferrerPolicy = "strict-origin-when-cross-origin"
			cfg.Policy.HSTS = secureheaders.HSTSConfig{
				Enable:            true,
				MaxAge:            31536000,
				IncludeSubDomains: true,
				Preload:           true,
			}
			cfg.Policy.CSP = secureheaders.CSPConfig{
				Enable:                  true,
				UpgradeInsecureRequests: true,
				Directives: []secureheaders.CSPDirective{
					{Name: "default-src", Self: true},
					{Name: "object-src", None: true},
					{Name: "frame-ancestors", None: true},
				},
			}
		}),
	},
	Routes: laravel.Routes{
		Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/", func(*web.Request) *web.Response {
				return web.Text("ready")
			})
		},
	},
})
```

**How it works and pitfalls:** `HSTS.Preload` requires both `IncludeSubDomains: true` and `MaxAge >= 31536000`, otherwise `laravel.New` returns `secureheaders.ErrInvalidHSTSPreload`. Only enable HSTS after TLS is live on the domain and all subdomains.

## Per-request CSP nonces in Goblade templates

**Goal:** Emit an inline script and style in a Goblade view whose `nonce` attributes match the response's `Content-Security-Policy` header on every request.

**Setup:** Register both `laravelsecureheaders.New()` and `blade.Package(bladesecureheaders.LaravelOptions(), blade.WithFS(bladeFS))`.

Template (`page.blade.html`):

```html
<!doctype html>
<html>
<head>
  <style nonce="{{ csp_nonce('style') }}">body { margin: 0; }</style>
</head>
<body>
  <script nonce="{{ csp_nonce() }}">window.boot = true;</script>
  <script nonce="@cspNonce('script')">window.ready = true;</script>
</body>
</html>
```

Route handler:

```go
route.Get("/page", func(r *web.Request) *web.Response {
	return blade.View(r, "page", nil).ToResponse()
})
```

**How it works and pitfalls:** `laravelsecureheaders.Middleware` installs a fresh `*secureheaders.NonceStore` on `r.Context()` before the route runs. `blade.View(r, "page", nil).ToResponse()` renders inside `next(r)` before the middleware applies headers, so every `csp_nonce()` and `@cspNonce` call in the template appears in `Content-Security-Policy`. Do not cache rendered HTML containing a nonce across different requests.

## Override the policy on one route without clobbering

**Goal:** Keep strict framing (`deny`) globally while allowing a specific embeddable widget route to use a different policy or header.

**Setup:** Attach `laravelsecureheaders.Middleware{Policy: widgetPolicy}` to the route, or set the header directly on the `*web.Response`.

```go
widgetCfg := secureheaders.DefaultConfig()
widgetCfg.XFrameOptions = ""
widgetCfg.CSP = secureheaders.CSPConfig{
	Enable: true,
	Directives: []secureheaders.CSPDirective{
		{Name: "frame-ancestors", Allow: []string{"https://partner.example.com"}},
	},
}
widgetPolicy, err := secureheaders.New(widgetCfg)
if err != nil {
	return err
}

route.Get("/widget", func(*web.Request) *web.Response {
	return web.HTML("<p>widget</p>")
}).Middleware(laravelsecureheaders.Middleware{Policy: widgetPolicy})
```

**How it works and pitfalls:** Route-level `Middleware{Policy: widgetPolicy}` applies `widgetPolicy` to the route's response and marks that response so the outer global `Middleware{}` does not re-apply global headers over it. For a single header override on one response, `web.HTML(...).WithHeader("X-Frame-Options", "DENY")` also works because `OverwriteExisting` is `false` by default.

## Standalone `net/http` middleware with nonces and server header removal

**Goal:** Apply security headers, strip `Server` and `X-Powered-By`, and emit per-request script nonces in a plain `net/http` server without Laravel for Go.

**Setup:** Import only `github.com/bowerbird-si/laravel-go-secure-headers`.

```go
cfg := secureheaders.DefaultConfig()
policy, err := secureheaders.New(cfg)
if err != nil {
	return err
}

handler := policy.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "internal-proxy")
	w.Header().Set("X-Powered-By", "internal-stack")
	nonce, err := secureheaders.Nonce(r.Context())
	if err != nil {
		http.Error(w, "nonce failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<script nonce="%s"></script>`, nonce)
}))
```

**How it works and pitfalls:** `policy.Middleware` intercepts `WriteHeader`, `Write`, and `Flush` so headers are applied immediately before the first write. Generate every nonce before writing any body bytes; nonces generated after headers are sent cannot be added to `Content-Security-Policy`.
