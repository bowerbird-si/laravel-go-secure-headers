// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"slices"
	"sync"

	"github.com/bowerbird-si/laravel-go-secure-headers/internal/noncehook"
)

func init() {
	noncehook.Register = func(generator func() (string, error)) any {
		return NonceOption(func(store *NonceStore) {
			store.generator = generator
		})
	}
}

// NonceTarget identifies a source directive for PHP's SecureHeaders::nonce.
type NonceTarget string

const (
	// NonceTargetScript adds nonces to script-src, the default in PHP's SecureHeaders::nonce.
	NonceTargetScript NonceTarget = "script"
	// NonceTargetStyle adds nonces to style-src, the style target in PHP's SecureHeaders::nonce.
	NonceTargetStyle NonceTarget = "style"
)

const defaultMaxNonces = 64

// NonceOption configures a request's NonceStore.
type NonceOption func(*NonceStore)

// WithMaxNonces sets the per-target limit. Zero disables generation, and negative limits
// select the default limit of 64.
func WithMaxNonces(limit int) NonceOption {
	return func(store *NonceStore) {
		store.limit = limit
		store.limitSet = true
	}
}

// withNonceGenerator sets a custom generator for tests inside package secureheaders.
func withNonceGenerator(generator func() (string, error)) NonceOption {
	return func(store *NonceStore) { store.generator = generator }
}

// NonceStore holds the request-specific script and style nonces managed by PHP's SecureHeaders.
// Its zero value is ready for use, and it must not be copied after first use.
type NonceStore struct {
	mu        sync.Mutex
	nonces    nonceSnapshot
	limit     int
	limitSet  bool
	generator func() (string, error)
}

type nonceSnapshot struct {
	script []string
	style  []string
}

func (n *nonceSnapshot) take(directive string) []string {
	switch directive {
	case "script-src":
		values := n.script
		n.script = nil
		return values
	case "style-src":
		values := n.style
		n.style = nil
		return values
	default:
		return nil
	}
}

// NewNonceStore creates a store for one request.
func NewNonceStore(opts ...NonceOption) *NonceStore {
	store := &NonceStore{}
	for _, opt := range opts {
		opt(store)
	}
	return store
}

// Nonce generates and registers a nonce for the target, as in PHP's SecureHeaders::nonce.
// Omitting the target selects script.
func (s *NonceStore) Nonce(target ...NonceTarget) (string, error) {
	if len(target) > 1 {
		return "", &Error{Kind: ErrInvalidNonce, Field: "nonce.target", Message: "at most one target is allowed"}
	}
	selected := NonceTargetScript
	if len(target) == 1 {
		selected = target[0]
	}
	values, err := s.target(selected)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	limit := defaultMaxNonces
	if s.limitSet && s.limit >= 0 {
		limit = s.limit
	}
	if len(*values) >= limit {
		return "", &Error{Kind: ErrInvalidNonce, Field: "nonce", Message: "per-target limit reached"}
	}
	generator := s.generator
	if generator == nil {
		generator = generateNonce
	}
	value, err := generator()
	if err != nil {
		return "", &Error{Kind: ErrInvalidNonce, Field: "nonce", Message: "generation failed", Cause: err}
	}
	if err := validateNonce(value); err != nil {
		return "", err
	}
	*values = append(*values, value)
	return value, nil
}

func generateNonce() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(random[:]), nil
}

func validateNonce(value string) error {
	if err := validateHeaderValue("nonce", value); err != nil {
		return err
	}
	if !validBase64(value) {
		return &Error{Kind: ErrInvalidNonce, Field: "nonce", Message: "expected non-empty standard base64"}
	}
	return nil
}

func (s *NonceStore) target(target NonceTarget) (*[]string, error) {
	switch target {
	case NonceTargetScript:
		return &s.nonces.script, nil
	case NonceTargetStyle:
		return &s.nonces.style, nil
	default:
		if err := validateHeaderValue("nonce.target", string(target)); err != nil {
			return nil, err
		}
		return nil, &Error{Kind: ErrInvalidNonce, Field: "nonce.target", Message: "expected script or style"}
	}
}

// RemoveNonce removes the first matching nonce from the target, as in PHP's SecureHeaders::removeNonce.
// An empty nonce clears all values for the target.
func (s *NonceStore) RemoveNonce(target NonceTarget, nonce string) error {
	values, err := s.target(target)
	if err != nil {
		return err
	}
	if err := validateHeaderValue("nonce", nonce); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if nonce == "" {
		*values = nil
	} else if i := slices.Index(*values, nonce); i >= 0 {
		*values = slices.Delete(*values, i, i+1)
	}
	return nil
}

// ClearNonces removes all registered nonces, as in PHP's SecureHeaders::removeNonce without arguments.
func (s *NonceStore) ClearNonces() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonces = nonceSnapshot{}
}

func (s *NonceStore) snapshot() nonceSnapshot {
	if s == nil {
		return nonceSnapshot{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return nonceSnapshot{script: slices.Clone(s.nonces.script), style: slices.Clone(s.nonces.style)}
}

type nonceStoreKey struct{}

// WithNonceStore attaches a request's nonce store to ctx.
func WithNonceStore(ctx context.Context, store *NonceStore) context.Context {
	return context.WithValue(ctx, nonceStoreKey{}, store)
}

// NonceStoreFrom retrieves the nonce store from ctx and reports whether it was set.
func NonceStoreFrom(ctx context.Context) (*NonceStore, bool) {
	store, ok := ctx.Value(nonceStoreKey{}).(*NonceStore)
	return store, ok && store != nil
}

// Nonce generates a nonce in the request's store, corresponding to PHP's csp_nonce helper.
func Nonce(ctx context.Context, target ...NonceTarget) (string, error) {
	store, ok := NonceStoreFrom(ctx)
	if !ok {
		return "", &Error{Kind: ErrInvalidNonce, Field: "nonce", Message: "no request nonce store"}
	}
	return store.Nonce(target...)
}

// RemoveNonce removes a nonce from the request's store, as in PHP's SecureHeaders::removeNonce.
// An empty nonce clears the target.
func RemoveNonce(ctx context.Context, target NonceTarget, nonce string) error {
	store, ok := NonceStoreFrom(ctx)
	if !ok {
		return &Error{Kind: ErrInvalidNonce, Field: "nonce", Message: "no request nonce store"}
	}
	return store.RemoveNonce(target, nonce)
}

// ClearNonces clears the request's store, as in PHP's SecureHeaders::removeNonce without arguments.
func ClearNonces(ctx context.Context) {
	if store, ok := NonceStoreFrom(ctx); ok {
		store.ClearNonces()
	}
}
