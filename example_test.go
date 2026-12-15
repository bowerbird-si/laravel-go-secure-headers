package secureheaders_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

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

func ExampleFromJSON() {
	policy, err := secureheaders.FromJSON([]byte(`{"csp":{"enable":true,"default-src":{"self":true}}}`))
	if err != nil {
		panic(err)
	}
	fmt.Println(policy.HeaderMap()["Content-Security-Policy"])
	// Output: default-src 'self'
}

func ExampleSecureHeaders_Middleware() {
	policy, err := secureheaders.New(secureheaders.DefaultConfig())
	if err != nil {
		panic(err)
	}
	handler := policy.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce, err := secureheaders.Nonce(r.Context())
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<script nonce="%s">console.log("example")</script>`, nonce)
	}), secureheaders.WithNonceGenerator(func() (string, error) {
		// Use a fixed value only for the example output.
		return "YWJj", nil
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.test", nil))
	fmt.Println(rec.Header().Get("Content-Security-Policy"))
	fmt.Println(rec.Body.String())
	// Output:
	// script-src 'nonce-YWJj'
	// <script nonce="YWJj">console.log("example")</script>
}
