// Package noncehook connects test-only nonce generator hooks inside this module
// without exposing a production override on the root secureheaders package.
package noncehook

// Register is initialized by package secureheaders to wrap a test-only nonce
// generator as a secureheaders.NonceOption.
var Register func(generator func() (string, error)) any
