package bladesecureheaders

import (
	"context"
	"html"

	"github.com/bowerbird-si/goblade"
	blade "github.com/bowerbird-si/goblade/laravel"
	"github.com/bowerbird-si/laravel-go-secure-headers"
)

// Options registers PHP's csp_nonce helper and @cspNonce directive.
// For example, <script nonce="{{ csp_nonce() }}"> generates a script nonce
// when the render context carries a [secureheaders.NonceStore].
func Options() []goblade.Option {
	return []goblade.Option{
		goblade.WithShare("csp_nonce", nonce),
		goblade.WithDirectiveFunc("cspNonce", nonceDirective),
	}
}

// LaravelOptions installs PHP's csp_nonce helper and @cspNonce directive.
// For example, install blade.Package(bladesecureheaders.LaravelOptions()) in
// the application alongside the Laravel security headers package.
func LaravelOptions() blade.Option { return blade.WithExtensions(Options()...) }

func nonce(ctx context.Context, args ...any) (string, error) {
	switch len(args) {
	case 0:
		return secureheaders.Nonce(ctx)
	case 1:
		switch target := args[0].(type) {
		case string:
			return secureheaders.Nonce(ctx, secureheaders.NonceTarget(target))
		case secureheaders.NonceTarget:
			return secureheaders.Nonce(ctx, target)
		}
		return "", invalidArgument("expected a script or style target")
	default:
		return "", invalidArgument("at most one target is allowed")
	}
}

func nonceDirective(ctx *goblade.DirectiveContext) (goblade.HTML, error) {
	if err := ctx.ChargeWork(1); err != nil {
		return goblade.HTML{}, err
	}
	var args []any
	switch len(ctx.Args) {
	case 0:
	case 1:
		args = []any{ctx.Args[0].Value}
	default:
		return goblade.HTML{}, invalidArgument("at most one target is allowed")
	}
	value, err := nonce(ctx.Context, args...)
	if err != nil {
		return goblade.HTML{}, err
	}
	escaped := html.EscapeString(value)
	if err := ctx.ChargeWork(len(escaped)); err != nil {
		return goblade.HTML{}, err
	}
	return goblade.TrustedHTML(escaped), nil
}

func invalidArgument(message string) error {
	return &secureheaders.Error{Kind: secureheaders.ErrInvalidNonce, Field: "nonce.target", Message: message}
}
