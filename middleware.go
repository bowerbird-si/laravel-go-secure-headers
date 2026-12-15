// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import "net/http"

// Middleware is the Go counterpart of PHP's SecureHeadersMiddleware::handle. It installs a fresh
// nonce store and applies security headers immediately before the final response headers.
func (s *SecureHeaders) Middleware(next http.Handler, opts ...NonceOption) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		store := NewNonceStore(opts...)
		wrapped := &responseWriter{ResponseWriter: w, policy: s, store: store}
		next.ServeHTTP(wrapped, r.WithContext(WithNonceStore(r.Context(), store)))
		wrapped.prepare()
	})
}

type responseWriter struct {
	http.ResponseWriter
	policy   *SecureHeaders
	store    *NonceStore
	prepared bool
}

// Unwrap exposes the underlying writer to http.ResponseController.
func (w *responseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *responseWriter) prepare() {
	if !w.prepared {
		if err := w.policy.Apply(w.Header(), w.store); err != nil {
			panic(http.ErrAbortHandler)
		}
		w.prepared = true
	}
}

// WriteHeader applies the security policy before the final status.
func (w *responseWriter) WriteHeader(status int) {
	if status < 100 || status >= 200 || status == http.StatusSwitchingProtocols {
		w.prepare()
	}
	w.ResponseWriter.WriteHeader(status)
}

// Write applies the security policy before the body is written.
func (w *responseWriter) Write(data []byte) (int, error) {
	w.prepare()
	return w.ResponseWriter.Write(data)
}

// Flush sends the buffered response after applying the security policy.
func (w *responseWriter) Flush() {
	_ = w.FlushError()
}

// FlushError sends the buffered response and returns any underlying flush error.
func (w *responseWriter) FlushError() error {
	writer := w.ResponseWriter
	for {
		switch f := writer.(type) {
		case interface{ FlushError() error }:
			w.prepare()
			return f.FlushError()
		case http.Flusher:
			w.prepare()
			f.Flush()
			return nil
		case interface{ Unwrap() http.ResponseWriter }:
			writer = f.Unwrap()
		default:
			return http.ErrNotSupported
		}
	}
}
