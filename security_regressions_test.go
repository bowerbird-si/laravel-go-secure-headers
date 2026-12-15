package secureheaders

import (
	"errors"
	"net/http"
	"testing"
)

func TestMalformedConfiguredHashesAndNoncesFailClosed(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"invalid-nonce?", "Q Q==", "QR==", "QQ=", "", " ", "Q", "QQ===", "QQ_"} {
		cfg := Config{CSP: CSPConfig{
			Enable:     true,
			Directives: []CSPDirective{{Name: "script-src", Nonces: []string{bad}}},
		}}
		if _, err := New(cfg); !errors.Is(err, ErrInvalidNonce) {
			t.Errorf("nonce %q: err = %v, want ErrInvalidNonce", bad, err)
		}

		hashCfg := Config{CSP: CSPConfig{
			Enable:     true,
			Directives: []CSPDirective{{Name: "script-src", Hashes: []CSPHashGroup{{Algorithm: "sha256", Values: []string{bad}}}}},
		}}
		if _, err := New(hashCfg); !errors.Is(err, ErrInvalidHash) {
			t.Errorf("hash %q: err = %v, want ErrInvalidHash", bad, err)
		}
	}

	unsupported := Config{CSP: CSPConfig{
		Enable:     true,
		Directives: []CSPDirective{{Name: "script-src", Hashes: []CSPHashGroup{{Algorithm: "sha777", Values: []string{"YWJj"}}}}},
	}}
	if _, err := New(unsupported); !errors.Is(err, ErrInvalidHash) {
		t.Errorf("unsupported hash algorithm: err = %v, want ErrInvalidHash", err)
	}
}

func TestDuplicateDirectivesRejectedAndSetDirectiveReplaces(t *testing.T) {
	t.Parallel()
	// Appending a second script-src to DefaultConfig must fail closed.
	cfg := DefaultConfig()
	cfg.CSP.Directives = append(cfg.CSP.Directives, CSPDirective{Name: "script-src", None: true})
	if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("duplicate CSP directive: err = %v, want ErrInvalidConfig", err)
	}

	// SetDirective replaces the existing script-src in place so None: true holds even with a request nonce.
	cfg = DefaultConfig()
	cfg.CSP.SetDirective(CSPDirective{Name: "script-src", None: true})
	policy, err := New(cfg)
	if err != nil {
		t.Fatalf("SetDirective valid config failed: %v", err)
	}
	store := NewNonceStore()
	if _, err := store.Nonce(NonceTargetScript); err != nil {
		t.Fatal(err)
	}
	headers, err := policy.HeadersWithNonces(store)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range headers {
		if h.Name == "Content-Security-Policy" && h.Value != "script-src 'none'" {
			t.Fatalf("CSP = %q, want %q", h.Value, "script-src 'none'")
		}
	}

	// Duplicate Permissions-Policy directive must fail closed; SetDirective replaces cleanly.
	permCfg := DefaultConfig()
	permCfg.PermissionsPolicy.Directives = append(permCfg.PermissionsPolicy.Directives, PermissionsDirective{Name: "camera", None: true})
	if _, err := New(permCfg); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("duplicate Permissions-Policy directive: err = %v, want ErrInvalidConfig", err)
	}
	permCfg = DefaultConfig()
	permCfg.PermissionsPolicy.SetDirective(PermissionsDirective{Name: "camera", None: true})
	if _, err := New(permCfg); err != nil {
		t.Fatalf("PermissionsPolicy.SetDirective failed: %v", err)
	}
}

func TestApplyUsesASCIIOnlyHeaderMatching(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	cfg.HSTS = HSTSConfig{Enable: true, MaxAge: 31536000, IncludeSubDomains: true, Preload: true}
	cfg.CSP.SetDirective(CSPDirective{Name: "default-src", Self: true})
	policy, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// U+017F (Latin Small Letter Long S) folds to 's' under Unicode strings.EqualFold,
	// but must NOT match ASCII header names or suppress real security headers.
	h := http.Header{}
	raw := map[string][]string(h)
	raw["Strict-Tran\u017fport-Security"] = []string{"max-age=0"}
	raw["Content-\u017fecurity-Policy"] = []string{"default-src *"}

	if err := policy.Apply(h, nil); err != nil {
		t.Fatal(err)
	}
	if got := h.Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains; preload" {
		t.Errorf("HSTS suppressed by non-ASCII key: got %q", got)
	}
	if got := h.Get("Content-Security-Policy"); got != "default-src 'self'" {
		t.Errorf("CSP suppressed by non-ASCII key: got %q", got)
	}
}
