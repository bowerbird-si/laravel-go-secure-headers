# laravel-go-secure-headers

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-secure-headers/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-secure-headers/actions/workflows/ci.yml) [![status: pre-release](https://img.shields.io/badge/status-pre--release-orange?style=flat)](#status-and-licence) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://github.com/bowerbird-si/laravel-go-secure-headers/blob/main/docs/index.md) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%2078%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE)
<!-- /kit:badges -->

Go port of [`bepsvpt/secure-headers`](https://github.com/bepsvpt/secure-headers): HTTP security headers, CSP, HSTS, Permissions-Policy, and middleware. Community package, not affiliated with Laravel.

The standard-library core works with `net/http`. Tests exercise the pinned PHP package’s defaults and builder cases.

**Status:** in development, not released yet.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-secure-headers
```

```go
package secureheaders_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-secure-headers"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	cfg := secureheaders.DefaultConfig()
	policy, err := secureheaders.New(cfg)
	if err != nil {
		panic(err)
	}
	fmt.Println(policy.HeaderMap()["X-Content-Type-Options"])
	// Output: nosniff
}
```

Go runs this example and the middleware and JSON examples in [`example_test.go`](example_test.go).

## PHP parity

<!-- kit:parity -->
Follows [bepsvpt/secure-headers](https://github.com/bepsvpt/secure-headers) 9.1.1 (commit `dd972411f9a2`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 43 | 38 | 5 | 0 | 78 | 2026-12-15 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-secure-headers/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- The Go middleware preserves application-set security headers by default. It can remove `Server` and `X-Powered-By` when their configured values are empty.
- CSP nonces are scoped to a request and use 128 bits of randomness. Generate them before writing the final response headers.
- Validation rejects header control characters, malformed structured-field keys and reporting URLs, unsafe CSP tokens, and HSTS preload without subdomains or a one-year max age. Invalid configured base64 nonces and hashes are omitted after control-character validation.
- JSON configuration accepts PHP-shaped arrays and objects. Use `DefaultConfig` to start from the shipped configuration.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-go-secure-headers/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-secure-headers` | `go.laravel.com` v0.3.0 | v0.3.0 | v0.3.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
48 tests · 78 PHP fixtures · 4 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-secure-headers`](https://github.com/bowerbird-si/laravel-rust-secure-headers): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [bepsvpt/secure-headers](https://github.com/bepsvpt/secure-headers). Its licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
