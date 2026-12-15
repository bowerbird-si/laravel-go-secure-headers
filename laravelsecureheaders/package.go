package laravelsecureheaders

import (
	"context"
	"fmt"
	"html/template"
	"slices"

	"github.com/bowerbird-si/laravel-go-secure-headers"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/middleware"
)

// Package installs the policy, middleware and view helper. It corresponds to
// PHP's Bepsvpt\SecureHeaders\SecureHeadersServiceProvider. The zero value
// installs the defaults, and each application owns its registered policy.
type Package struct {
	configure []func(cfg *Config)
}

// New constructs a [Package], the counterpart of PHP's
// Bepsvpt\SecureHeaders\SecureHeadersServiceProvider. Configure callbacks run
// in order after the environment is read. For example, install
// laravelsecureheaders.New() in laravel.Options.Packages to use the defaults.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register installs the validated policy and the csp_nonce helper, as PHP's
// Bepsvpt\SecureHeaders\SecureHeadersServiceProvider does for Laravel.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return fmt.Errorf("laravelsecureheaders: %w: package is nil", secureheaders.ErrInvalidConfig)
	}

	cfg := DefaultConfig()
	cfg.readFrom(app.Env())
	if err := app.Env().Err(); err != nil {
		return fmt.Errorf("laravelsecureheaders: %w", err)
	}
	for _, configure := range p.configure {
		if configure != nil {
			configure(&cfg)
		}
	}
	if cfg.NonceGenerator != nil && app.Config().App.Env != config.Testing {
		return fmt.Errorf("laravelsecureheaders: %w: NonceGenerator requires APP_ENV=testing", secureheaders.ErrInvalidConfig)
	}
	policy, err := secureheaders.New(cfg.Policy)
	if err != nil {
		return err
	}
	app.Services(&service{policy: policy, config: cfg.Clone()})

	if cfg.AttachGlobal {
		app.Middleware(func(m *laravel.Middleware) {
			replaced := false
			for i, existing := range m.Global {
				if _, ok := existing.(middleware.SecurityHeaders); ok {
					m.Global[i] = Middleware{}
					replaced = true
				}
			}
			if !replaced {
				m.Global.Prepend(Middleware{})
			}
		})
	}
	app.ViewFuncs(func(ctx context.Context) template.FuncMap {
		return template.FuncMap{
			"csp_nonce": func(targets ...string) (string, error) { return CSPNonce(ctx, targets...) },
		}
	})
	return nil
}

type service struct {
	policy *secureheaders.SecureHeaders
	config Config
}

// From returns the application's registered policy, the counterpart of PHP's
// app(SecureHeaders::class). It panics if ctx has no registered [Package].
func From(ctx context.Context) *secureheaders.SecureHeaders {
	return laravel.ServicesOf[*service](ctx).policy
}

// Lookup returns the registered policy and whether it is available in ctx,
// corresponding to checking for PHP's SecureHeaders binding before resolving it.
func Lookup(ctx context.Context) (*secureheaders.SecureHeaders, bool) {
	svc := lookupService(ctx)
	if svc == nil {
		return nil, false
	}
	return svc.policy, true
}

func lookupService(ctx context.Context) (svc *service) {
	// ServicesOf panics when the application scope or registration is absent.
	defer func() {
		if recover() != nil {
			svc = nil
		}
	}()
	return laravel.ServicesOf[*service](ctx)
}

// ConfigFrom returns an independent copy of the registered adapter settings,
// including PHP's config('secure-headers') policy. It panics if ctx has no
// registered [Package].
func ConfigFrom(ctx context.Context) Config {
	return laravel.ServicesOf[*service](ctx).config.Clone()
}

// CSPNonce generates a nonce in the request's store, corresponding to PHP's
// csp_nonce($target = 'script'). For example, {{ csp_nonce "style" }} registers
// a nonce for style-src in a native HTML template.
func CSPNonce(ctx context.Context, target ...string) (string, error) {
	switch len(target) {
	case 0:
		return Nonce(ctx)
	case 1:
		return Nonce(ctx, secureheaders.NonceTarget(target[0]))
	default:
		return "", &secureheaders.Error{
			Kind:    secureheaders.ErrInvalidNonce,
			Field:   "nonce.target",
			Message: "at most one target is allowed",
		}
	}
}

// Nonce generates and registers a nonce as PHP's SecureHeaders::nonce does.
// For example, Nonce(r) registers a script nonce on the current request.
func Nonce(ctx context.Context, target ...secureheaders.NonceTarget) (string, error) {
	return secureheaders.Nonce(ctx, target...)
}

// RemoveNonce removes a registered nonce as PHP's SecureHeaders::removeNonce
// does. An empty nonce clears all values for target.
func RemoveNonce(ctx context.Context, target secureheaders.NonceTarget, nonce string) error {
	return secureheaders.RemoveNonce(ctx, target, nonce)
}

// ClearNonces clears the request's nonce store, corresponding to PHP's
// SecureHeaders::removeNonce without arguments.
func ClearNonces(ctx context.Context) { secureheaders.ClearNonces(ctx) }
