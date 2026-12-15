package secureheaderstest

import (
	"testing"

	"github.com/bowerbird-si/laravel-go-secure-headers"
	"github.com/bowerbird-si/laravel-go-secure-headers/internal/noncehook"
)

// NonceGenerator returns a [secureheaders.NonceOption] that uses generator for
// deterministic nonce output during tests. It requires a non-nil [testing.TB]
// and panics if invoked outside go test.
func NonceGenerator(tb testing.TB, generator func() (string, error)) secureheaders.NonceOption {
	if tb == nil || !testing.Testing() {
		panic("secureheaderstest: NonceGenerator requires go test and a non-nil testing.TB")
	}
	tb.Helper()
	return noncehook.Register(generator).(secureheaders.NonceOption)
}
