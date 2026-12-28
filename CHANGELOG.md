# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows the
versioning rules: while the version is `0.x`, a minor release may break, a patch release does not.

## [Unreleased]

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0) and `github.com/bowerbird-si/goblade` v0.10.0 (was v0.8.2).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).
- Updated `github.com/bowerbird-si/goblade` to v0.10.0.

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-secure-headers v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-secure-headers@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-secure-headers v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-secure-headers v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-secure-headers@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-secure-headers v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-15

Requires `go.laravel.com` v0.3.0 (optional; root package `secureheaders` uses only the Go standard library) and Go 1.27 or newer.

### Added

- Stdlib-only `secureheaders` core package porting `bepsvpt/secure-headers` 9.1.1 (MIT): CSP (all 21 directives, sandbox, Trusted Types, report-only, hashes, and nonces), HSTS, Permissions-Policy (all 36 defaults), Clear-Site-Data, Expect-CT, Reporting-Endpoints, NEL, COOP/COEP/CORP, standard security headers, PHP-shaped JSON config loader (`ParseConfigJSON`, `FromJSON`, `FromFile`, `LoadConfigFile`), request-scoped 128-bit `crypto/rand` `NonceStore`, and `net/http` middleware.
- `laravelsecureheaders` adapter (`Package`, `Config` with `SECURE_HEADERS_*` environment variables and bounded JSON file loading, `Middleware` replacing `middleware.SecurityHeaders{}` in-place with route-level override support, and native `html/template` `csp_nonce` helper).
- `bladesecureheaders` adapter exposing `csp_nonce()` and `@cspNonce` to Goblade templates (Laravel and standalone).
- `secureheaderstest` package providing `NonceGenerator(tb testing.TB, ...)` for deterministic nonce testing inside `go test`.
- Fail-closed validation against ASCII control-byte header injection, non-ASCII or delimiter-bearing CSP tokens, duplicate CSP and Permissions-Policy directives, unsupported hash algorithms, malformed configured hashes and nonces, non-compliant HSTS preload configurations, and Unix FIFO startup hangs.
- 78 synced PHP 8.5.12 parity fixtures (`full` parity across all 43 shared ability IDs: 33 covered, 10 diverged, 0 planned), four native Go fuzz targets, threat model (`design/threat-model.md`), and user documentation (`docs/`).
