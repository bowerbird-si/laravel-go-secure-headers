# laravel-go-secure-headers

Go port of [`bepsvpt/secure-headers`](https://github.com/bepsvpt/secure-headers): HTTP security headers, CSP, HSTS, Permissions-Policy, and middleware for Go and Laravel for Go.

It serializes HTTP security headers from typed Go structs or PHP-shaped JSON configuration, ships a stdlib-only core package (`secureheaders`) with `net/http` middleware, integrates with Laravel for Go and native `html/template` views (`laravelsecureheaders`), and exposes per-request CSP nonces (`csp_nonce()` and `@cspNonce`) to Goblade templates (`bladesecureheaders`).

| If you want to… | Read |
| --- | --- |
| Install the package and add security headers to your first app | [Getting started](getting-started.md) |
| Configure headers, JSON files, environment variables, and overrides | [Configuration](configuration.md) |
| Set up Content-Security-Policy, hashes, and per-request nonces in views | [CSP and nonces](csp-and-nonces.md) |
| Follow end-to-end recipes for Laravel, Goblade, routes, and `net/http` | [Cookbook](cookbook.md) |
| Map PHP config keys, builders, and helpers to Go | [Migrating from PHP](migrating-from-php.md) |
| Diagnose startup errors, missing nonces, or header conflicts | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, validation rules, and threat model | [Security](security.md) |

See the [README](../README.md#differences-from-php) for the summary of every deliberate difference from the PHP package.

Community package, not affiliated with Laravel.
