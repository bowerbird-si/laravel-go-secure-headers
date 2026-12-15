# Security headers threat model

The package translates application configuration into HTTP response headers and
shares CSP nonces between each request handler and its response policy.

## Assets and trust boundaries

- Header syntax and policy integrity at the boundary between configuration and
  HTTP response serialization.
- Nonce unpredictability and isolation between requests. A handler can read its
  own nonce through the request context. A custom generator runs as trusted
  application code.
- Configuration may come from a file or another input source. JSON parsing
  limits the number of input bytes and nesting levels before constructing the
  configuration. Typed Go configuration is supplied by the application.
- Middleware applies headers at commit time. Application-selected headers and
  changes by later HTTP intermediaries remain under their respective owners'
  control.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| Response splitting or smuggling via header values | Reject ASCII control bytes before trimming, URL filtering, or serialization, including values in disabled policies. |
| CSP directive or keyword injection | Use fixed directive and keyword sets, validate scheme syntax, reject separators and quotes inside unquoted sources, and validate base64 before quoting nonces and hashes. |
| Structured-field injection | Validate feature and endpoint names as lowercase structured-field keys. Validate quoted URLs and reject raw quote and escape characters. |
| Accidental long-lived HSTS preload | Require subdomains and at least one year of max-age when preload is enabled. |
| Nonce guessing, cross-request reuse, or excessive accumulation | Generate 128 random bits per nonce, use a separate synchronized store per request, and cap stored values per target. |
| Conflicting or partial header writes | Validate and clone configuration before use. Build headers before applying them, preserve application headers by default, and add request nonces before committing the response. |

## Fuzzing and residual risks

Fuzz JSON structure and bounds, CSP source boundaries, Permissions-Policy URL
quoting, and control-byte rejection. Seed each target with accepted values and
malformed or delimiter-bearing input. Race tests exercise shared nonce stores.

Policy choices remain the application's responsibility. Broad sources,
report-only policies, insecure reporting endpoints, and omitted directives can
reduce protection. Browsers differ in support for older headers. Report
endpoints are emitted as configured and may receive browser-originated reports
containing request metadata. Nonces generated after the final response headers
are sent cannot affect that response. An application must also keep a nonce
and its corresponding HTML together when caching responses. A custom nonce
generator can return predictable base64 values.
