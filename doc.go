// Package secureheaders builds HTTP security headers and provides net/http middleware.
// It ports bepsvpt/secure-headers 9.1.1 using the Go standard library.
//
// Use DefaultConfig and New for the upstream defaults. Use SecureHeaders.Middleware
// to apply headers and create a request nonce store, or SecureHeaders.Apply to set
// headers on an existing http.Header.
package secureheaders
