package laravelsecureheaders

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"

	"github.com/bowerbird-si/laravel-go-secure-headers"
	"go.laravel.com/web"
)

// Middleware sets security headers on Laravel for Go responses. It corresponds
// to PHP's Bepsvpt\SecureHeaders\SecureHeadersMiddleware.
type Middleware struct {
	// Policy overrides the registered policy for this route or stack.
	// For example, route.Middleware(Middleware{Policy: strict}) installs strict
	// in place of the application's global policy on that route.
	Policy *secureheaders.SecureHeaders
}

type overrideKey struct{}

// Handle applies PHP's SecureHeadersMiddleware::handle behavior and makes
// a request-local nonce store available while the response renders.
func (m Middleware) Handle(r *web.Request, next web.Next) *web.Response {
	ctx := r.Context()
	svc := lookupService(ctx)
	policy := m.Policy
	if policy == nil {
		if svc == nil {
			return web.Fail(fmt.Errorf("laravelsecureheaders: %w: install the package or set Middleware.Policy", secureheaders.ErrInvalidConfig))
		}
		policy = svc.policy
	}

	store, ok := secureheaders.NonceStoreFrom(ctx)
	if !ok {
		var options []secureheaders.NonceOption
		if svc != nil {
			options = []secureheaders.NonceOption{
				secureheaders.WithMaxNonces(svc.config.MaxNonces),
				secureheaders.WithNonceGenerator(svc.config.NonceGenerator),
			}
		}
		store = secureheaders.NewNonceStore(options...)
		ctx = secureheaders.WithNonceStore(ctx, store)
		r = r.WithContext(ctx)
	}

	override, ok := ctx.Value(overrideKey{}).(*atomic.Pointer[web.Response])
	if !ok {
		override = new(atomic.Pointer[web.Response])
		r = r.WithContext(context.WithValue(ctx, overrideKey{}, override))
	}

	res := next(r)
	// Track the response itself so middleware that replaces the response still
	// gets the enclosing policy applied to its replacement.
	if override.Load() == res {
		return res
	}
	if res.Header == nil {
		res.Header = make(http.Header)
	}
	if err := policy.Apply(res.Header, store); err != nil {
		return web.Fail(err)
	}
	if m.Policy != nil {
		override.Store(res)
	}
	return res
}
