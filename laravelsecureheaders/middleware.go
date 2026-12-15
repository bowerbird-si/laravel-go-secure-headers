package laravelsecureheaders

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"

	"github.com/bowerbird-si/laravel-go-secure-headers"
	"github.com/bowerbird-si/laravel-go-secure-headers/internal/noncehook"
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

type requestStateKey struct{}

// requestState tracks the request-local nonce store and route-level override
// created by the outermost Laravel Middleware invocation for one HTTP request.
type requestState struct {
	svc      *service
	done     <-chan struct{}
	isGlobal bool
	finished atomic.Bool
	store    *secureheaders.NonceStore
	override atomic.Pointer[web.Response]
}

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

	isGlobal := r.Route().URI == ""
	state, _ := ctx.Value(requestStateKey{}).(*requestState)
	sameRequest := state != nil &&
		!state.finished.Load() &&
		state.svc == svc &&
		(state.done == r.Done() || (!isGlobal && state.isGlobal))
	if !sameRequest {
		var options []secureheaders.NonceOption
		if svc != nil {
			options = append(options, secureheaders.WithMaxNonces(svc.config.MaxNonces))
			if svc.config.NonceGenerator != nil {
				options = append(options, noncehook.Register(svc.config.NonceGenerator).(secureheaders.NonceOption))
			}
		}
		store := secureheaders.NewNonceStore(options...)
		state = &requestState{
			svc:      svc,
			done:     r.Done(),
			isGlobal: isGlobal,
			store:    store,
		}
		defer state.finished.Store(true)
		ctx = secureheaders.WithNonceStore(ctx, store)
		ctx = context.WithValue(ctx, requestStateKey{}, state)
		r = r.WithContext(ctx)
	}

	res := next(r)
	// Track the response itself so middleware that replaces the response still
	// gets the enclosing policy applied to its replacement.
	if state.override.Load() == res {
		return res
	}
	if res.Header == nil {
		res.Header = make(http.Header)
	}
	if err := policy.Apply(res.Header, state.store); err != nil {
		return web.Fail(err)
	}
	if m.Policy != nil {
		state.override.Store(res)
	}
	return res
}
