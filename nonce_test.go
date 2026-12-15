// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestNonceLifecycle(t *testing.T) {
	t.Parallel()
	policy := newPolicy(t, DefaultConfig())
	for i := 0; i < 10; i++ {
		store := NewNonceStore()
		ctx := WithNonceStore(context.Background(), store)
		if got, ok := NonceStoreFrom(ctx); !ok || got != store {
			t.Fatalf("nonce store from context = %v, %t", got, ok)
		}
		script, err := Nonce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(script)
		if err != nil || len(raw) != 16 || len(script) != 24 {
			t.Fatalf("unexpected generated nonce size: encoded %d bytes, decoded %d bytes: %v", len(script), len(raw), err)
		}
		second, err := Nonce(ctx, NonceTargetScript)
		if err != nil {
			t.Fatal(err)
		}
		style, err := Nonce(ctx, NonceTargetStyle)
		if err != nil {
			t.Fatal(err)
		}
		check := func(want string) {
			t.Helper()
			headers, err := policy.HeadersWithNonces(store)
			if err != nil {
				t.Fatal(err)
			}
			var got string
			for _, header := range headers {
				if header.Name == "Content-Security-Policy" {
					got = header.Value
				}
			}
			if got != want {
				t.Fatalf("CSP = %q, want %q", got, want)
			}
		}
		check("script-src 'nonce-" + script + "' 'nonce-" + second + "'; style-src 'nonce-" + style + "'")
		if err := RemoveNonce(ctx, NonceTargetScript, script); err != nil {
			t.Fatal(err)
		}
		check("script-src 'nonce-" + second + "'; style-src 'nonce-" + style + "'")
		if err := RemoveNonce(ctx, NonceTargetStyle, ""); err != nil {
			t.Fatal(err)
		}
		check("script-src 'nonce-" + second + "'")
		ClearNonces(ctx)
		check("")
		if policy.HeaderMap()["Content-Security-Policy"] != "" {
			t.Fatal("nonce leaked to policy")
		}
	}
}

func TestNonceOptions(t *testing.T) {
	t.Parallel()
	const nonce = "YWJj"
	store := NewNonceStore(WithMaxNonces(1), withNonceGenerator(func() (string, error) { return nonce, nil }))
	if value, err := store.Nonce(); value != nonce || err != nil {
		t.Fatalf("script nonce = %q, %v", value, err)
	}
	if _, err := store.Nonce(); !errors.Is(err, ErrInvalidNonce) {
		t.Errorf("limit error = %v", err)
	}
	if value, err := store.Nonce(NonceTargetStyle); value != nonce || err != nil {
		t.Fatalf("style nonce at script limit = %q, %v", value, err)
	}
	if err := store.RemoveNonce(NonceTargetScript, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Nonce(); err != nil {
		t.Fatalf("nonce after removal: %v", err)
	}
	if _, err := store.Nonce("image"); !errors.Is(err, ErrInvalidNonce) {
		t.Errorf("invalid target error = %v", err)
	}
	if _, err := store.Nonce(NonceTargetScript, NonceTargetStyle); !errors.Is(err, ErrInvalidNonce) {
		t.Errorf("multiple target error = %v", err)
	}
	if _, err := Nonce(context.Background()); !errors.Is(err, ErrInvalidNonce) {
		t.Errorf("missing store error = %v", err)
	}
	if _, err := NewNonceStore(WithMaxNonces(0)).Nonce(); !errors.Is(err, ErrInvalidNonce) {
		t.Errorf("zero limit error = %v", err)
	}
	var zero NonceStore
	for i := 0; i < 64; i++ {
		if _, err := zero.Nonce(); err != nil {
			t.Fatalf("generating nonce %d with zero-value store: %v", i+1, err)
		}
	}
	if _, err := zero.Nonce(); !errors.Is(err, ErrInvalidNonce) {
		t.Errorf("default limit error = %v", err)
	}
	for _, tc := range []struct {
		value string
		want  error
	}{
		{"", ErrInvalidNonce},
		{"QQA_", ErrInvalidNonce},
		{"Q", ErrInvalidNonce},
		{"QA=", ErrInvalidNonce},
		{"QR==", ErrInvalidNonce},
		{"Q A=", ErrInvalidNonce},
		{"YWJj\r\n", ErrHeaderInjection},
		{"YWJj\x00", ErrHeaderInjection},
		{"YWJj\x7f", ErrHeaderInjection},
		{"YWJj\t", ErrHeaderInjection},
	} {
		s := NewNonceStore(withNonceGenerator(func() (string, error) { return tc.value, nil }))
		if _, err := s.Nonce(); !errors.Is(err, tc.want) {
			t.Errorf("nonce %q: error = %v, want %v", tc.value, err, tc.want)
		}
		if len(s.snapshot().script) != 0 {
			t.Error("stored a rejected nonce")
		}
	}
	cause := errors.New("generator failed")
	failing := NewNonceStore(withNonceGenerator(func() (string, error) { return "", cause }))
	_, err := failing.Nonce()
	if !errors.Is(err, ErrInvalidNonce) || !errors.Is(err, cause) || errors.Unwrap(err) != cause {
		t.Errorf("generator error chain = %v", err)
	}
}

func TestNonceCSPNonePrecedence(t *testing.T) {
	policy := jsonPolicy(t, `{"csp":{"enable":true,"script-src":{"none":true,"self":true,"nonces":["YWJj"]}}}`)
	store := NewNonceStore(withNonceGenerator(func() (string, error) { return "ZGVm", nil }))
	if _, err := store.Nonce(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Nonce(NonceTargetStyle); err != nil {
		t.Fatal(err)
	}
	headers, err := policy.HeadersWithNonces(store)
	if err != nil || len(headers) != 1 || headers[0].Value != "script-src 'none'; style-src 'nonce-ZGVm'" {
		t.Fatalf("headers = %v, error = %v", headers, err)
	}
}

func TestConcurrentNonceStore(t *testing.T) {
	policy := newPolicy(t, Config{CSP: CSPConfig{Enable: true}})
	store := NewNonceStore(WithMaxNonces(64))
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Go(func() {
			if _, err := store.Nonce(); err != nil {
				t.Errorf("nonce creation: %v", err)
			}
			value, err := store.Nonce(NonceTargetStyle)
			if err != nil {
				t.Errorf("style nonce creation: %v", err)
			} else if err := store.RemoveNonce(NonceTargetStyle, value); err != nil {
				t.Errorf("style nonce removal: %v", err)
			}
			if _, err := policy.HeadersWithNonces(store); err != nil {
				t.Errorf("generate headers: %v", err)
			}
		})
	}
	wg.Wait()
	headers, err := policy.HeadersWithNonces(store)
	if err != nil || len(headers) != 1 || strings.Count(headers[0].Value, "'nonce-") != 64 || strings.Contains(headers[0].Value, "style-src") {
		t.Fatalf("unexpected nonce header state: %v, %v", headers, err)
	}
}
