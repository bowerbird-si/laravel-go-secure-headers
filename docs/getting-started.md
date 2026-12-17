# Getting started

Install `laravel-go-secure-headers`, emit default security headers from the stdlib-only core, or register the Laravel for Go middleware and Goblade nonce helper.

## Prerequisites

- Go 1.27 or newer.
- Optional: Laravel for Go (`go.laravel.com` v0.4.0) for `laravelsecureheaders`, and [Goblade](https://oss.bowerbird.si/goblade/) for `bladesecureheaders`.

## Install

```shellscript
go get github.com/bowerbird-si/laravel-go-secure-headers
```

## Minimal core example

The root package `secureheaders` uses only the Go standard library. `DefaultConfig()` matches the defaults shipped in `bepsvpt/secure-headers` 9.1.1:

```go
package main

import (
	"fmt"

	secureheaders "github.com/bowerbird-si/laravel-go-secure-headers"
)

func main() {
	cfg := secureheaders.DefaultConfig()
	policy, err := secureheaders.New(cfg)
	if err != nil {
		panic(err)
	}
	fmt.Println(policy.HeaderMap()["X-Content-Type-Options"])
	// Output: nosniff
}
```

## Laravel for Go setup

Register `laravelsecureheaders.New()` in `laravel.Options.Packages`. By default it replaces Laravel's built-in `middleware.SecurityHeaders{}` on the global stack with `laravelsecureheaders.Middleware{}` and registers the `csp_nonce` function for native `html/template` views:

```go
app, err := laravel.New(laravel.Options{
	Packages: []laravel.Package{
		laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
			cfg.Policy.XFrameOptions = "deny"
			cfg.Policy.HSTS.Enable = true
			cfg.Policy.HSTS.IncludeSubDomains = true
			cfg.Policy.HSTS.Preload = true
		}),
	},
	Routes: laravel.Routes{
		Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/", func(*web.Request) *web.Response {
				return web.Text("ok")
			})
		},
	},
})
```

If you render views with Goblade, add `bladesecureheaders.LaravelOptions()` to `blade.Package(...)`:

```go
Packages: []laravel.Package{
	laravelsecureheaders.New(),
	blade.Package(bladesecureheaders.LaravelOptions(), blade.WithFS(bladeFS)),
}
```

## Next

- [Configuration](configuration.md) — every header, JSON file loading, and `SECURE_HEADERS_*` environment variables.
- [CSP and nonces](csp-and-nonces.md) — building Content Security Policies and using `csp_nonce()` in templates.
- [Cookbook](cookbook.md) — complete working recipes backed by CI tests.
