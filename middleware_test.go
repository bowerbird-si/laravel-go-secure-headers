// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMiddlewareCommitPaths(t *testing.T) {
	policy := newPolicy(t, DefaultConfig())
	for _, tc := range []struct {
		name, body string
		status     int
		flush      bool
	}{
		{"no writes", "", http.StatusOK, false},
		{"implicit status", "response", http.StatusOK, false},
		{"explicit status", "", http.StatusNoContent, false},
		{"flush", "", http.StatusOK, true},
		{"binary response", "\x01\x02", http.StatusOK, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler := policy.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if underlying := w.(interface{ Unwrap() http.ResponseWriter }).Unwrap(); underlying != rec {
					t.Fatalf("unwrap = %v", underlying)
				}
				w.Header().Set("X-Frame-Options", "DENY")
				w.Header().Set("X-Powered-By", "sample")
				w.Header().Set("Server", "sample")
				w.Header().Set("Content-Type", "application/octet-stream")
				if _, err := Nonce(r.Context()); err != nil {
					t.Fatal(err)
				}
				if tc.flush {
					w.(http.Flusher).Flush()
					// Anything registered after the first flush cannot enter the committed CSP.
					if _, err := Nonce(r.Context(), NonceTargetStyle); err != nil {
						t.Fatal(err)
					}
				}
				if tc.status != http.StatusOK {
					w.WriteHeader(tc.status)
				}
				if tc.body != "" {
					if _, err := w.Write([]byte(tc.body)); err != nil {
						t.Fatal(err)
					}
				}
			}), WithNonceGenerator(func() (string, error) { return "YWJj", nil }))
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.test", nil))
			response := rec.Result()
			defer response.Body.Close()
			if response.StatusCode != tc.status || rec.Body.String() != tc.body || rec.Flushed != tc.flush {
				t.Fatalf("status = %v, body = %q, flushed = %t", response.StatusCode, rec.Body.String(), rec.Flushed)
			}
			h := response.Header
			if h.Get("Content-Security-Policy") != "script-src 'nonce-YWJj'" ||
				h.Get("X-Frame-Options") != "DENY" || h.Get("Content-Type") != "application/octet-stream" ||
				h.Get("Server") != "" || h.Get("X-Powered-By") != "" {
				t.Errorf("response headers = %v", h)
			}
		})
	}
}

func TestMiddlewareRequestIsolation(t *testing.T) {
	policy := newPolicy(t, DefaultConfig())
	var previous *NonceStore
	handler := policy.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		store, ok := NonceStoreFrom(r.Context())
		if !ok || store == previous {
			t.Fatal("middleware reused a request store")
		}
		previous = store
		if r.URL.Path == "/first" {
			if _, err := Nonce(r.Context()); err != nil {
				t.Fatal(err)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	for _, path := range []string{"/first", "/second"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.test"+path, nil))
		csp := rec.Header().Get("Content-Security-Policy")
		if path == "/first" && !strings.HasPrefix(csp, "script-src 'nonce-") || path == "/second" && csp != "" {
			t.Errorf("%s: CSP = %q", path, csp)
		}
	}
}

type informationalWriter struct {
	*httptest.ResponseRecorder
	hints http.Header
}

func (w *informationalWriter) WriteHeader(status int) {
	if status == http.StatusEarlyHints {
		w.hints = w.Header().Clone()
		return
	}
	w.ResponseRecorder.WriteHeader(status)
}

func TestMiddlewareEarlyHints(t *testing.T) {
	w := &informationalWriter{ResponseRecorder: httptest.NewRecorder()}
	handler := newPolicy(t, DefaultConfig()).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</sample.css>; rel=preload; as=style")
		w.WriteHeader(http.StatusEarlyHints)
		if _, err := Nonce(r.Context()); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusOK)
	}), WithNonceGenerator(func() (string, error) { return "YWJj", nil }))
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://example.test", nil))
	if w.hints.Get("Link") == "" || w.hints.Get("Content-Security-Policy") != "" ||
		w.Header().Get("Content-Security-Policy") != "script-src 'nonce-YWJj'" {
		t.Errorf("early hints = %v, final header = %v", w.hints, w.Header())
	}
}

type basicWriter struct{ http.ResponseWriter }

func TestMiddlewareUnsupportedFlush(t *testing.T) {
	rec := httptest.NewRecorder()
	handler := newPolicy(t, DefaultConfig()).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).Flush(); !errors.Is(err, http.ErrNotSupported) {
			t.Errorf("flush error = %v", err)
		}
		if _, err := Nonce(r.Context()); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusOK)
	}), WithNonceGenerator(func() (string, error) { return "YWJj", nil }))
	handler.ServeHTTP(basicWriter{rec}, httptest.NewRequest(http.MethodGet, "https://example.test", nil))
	if csp := rec.Header().Get("Content-Security-Policy"); csp != "script-src 'nonce-YWJj'" {
		t.Errorf("CSP = %q", csp)
	}
}
