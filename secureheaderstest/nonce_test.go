package secureheaderstest_test

import (
	"testing"

	"github.com/bowerbird-si/laravel-go-secure-headers"
	"github.com/bowerbird-si/laravel-go-secure-headers/secureheaderstest"
)

func TestNonceGenerator(t *testing.T) {
	t.Parallel()
	store := secureheaders.NewNonceStore(secureheaderstest.NonceGenerator(t, func() (string, error) {
		return "YWJj", nil
	}))
	got, err := store.Nonce()
	if err != nil {
		t.Fatal(err)
	}
	if got != "YWJj" {
		t.Fatalf("nonce = %q, want YWJj", got)
	}

	defer func() {
		if recover() == nil {
			t.Fatal("expected panic on nil testing.TB")
		}
	}()
	_ = secureheaderstest.NonceGenerator(nil, func() (string, error) { return "YWJj", nil })
}
