package bladesecureheaders_test

import (
	"errors"
	"fmt"
	"html"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/bowerbird-si/goblade"
	blade "github.com/bowerbird-si/goblade/laravel"
	"github.com/bowerbird-si/laravel-go-secure-headers"
	"github.com/bowerbird-si/laravel-go-secure-headers/bladesecureheaders"
	"github.com/bowerbird-si/laravel-go-secure-headers/laravelsecureheaders"
	"github.com/bowerbird-si/laravel-go-secure-headers/secureheaderstest"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestLaravelBladeNoncesMatchCSP(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{"page.blade.html": {Data: []byte(`
<script nonce="{{ csp_nonce() }}"></script>
<script nonce="{{ csp_nonce('script') }}"></script>
<style nonce="{{ csp_nonce('style') }}"></style>
<script nonce="@cspNonce('script')"></script>
`)}}
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{
			laravelsecureheaders.New(),
			blade.Package(bladesecureheaders.LaravelOptions(), blade.WithFS(files)),
		},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/", func(r *web.Request) *web.Response {
				return blade.View(r, "page", nil).ToResponse()
			})
		}},
	}, laraveltest.Env(map[string]string{"APP_DEBUG": "false"}))

	attrs := regexp.MustCompile(`nonce="([^"]+)"`)
	var seen sync.Map
	check := func(t *testing.T) {
		t.Helper()
		res := app.Get("/").AssertOK()
		matches := attrs.FindAllStringSubmatch(res.Body, -1)
		if len(matches) != 4 {
			t.Fatalf("want four nonce attributes, got %d", len(matches))
		}
		var tokens []string
		for _, match := range matches {
			value := html.UnescapeString(match[1])
			if _, duplicate := seen.LoadOrStore(value, true); duplicate {
				t.Errorf("nonce %q appeared more than once", value)
			}
			tokens = append(tokens, "'nonce-"+value+"'")
		}
		res.AssertHeader("Content-Security-Policy",
			"script-src "+strings.Join([]string{tokens[0], tokens[1], tokens[3]}, " ")+"; style-src "+tokens[2])
	}
	check(t)
	check(t)
	for i := range 12 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			check(t)
		})
	}
}

func TestStandalone(t *testing.T) {
	t.Parallel()
	engine := goblade.NewEnvironment(bladesecureheaders.Options()...)
	ctx := secureheaders.WithNonceStore(t.Context(), secureheaders.NewNonceStore(
		secureheaderstest.NonceGenerator(t, func() (string, error) { return "+/8=", nil }),
	))
	data := map[string]any{"target": secureheaders.NonceTargetStyle}
	rendered, err := engine.RenderString(`{{ csp_nonce(target) }} @cspNonce(target) @cspNonce()`, data, goblade.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(html.UnescapeString(rendered)); len(got) != 3 || got[0] != "+/8=" || got[1] != "+/8=" || got[2] != "+/8=" {
		t.Fatalf("rendered %q, want three nonce values", rendered)
	}

	for _, template := range []string{`{{ csp_nonce() }}`, `@cspNonce()`} {
		if _, err := engine.RenderString(template, nil); !errors.Is(err, secureheaders.ErrInvalidNonce) {
			t.Errorf("%s without a nonce store: got %v, want ErrInvalidNonce", template, err)
		}
	}
	for _, template := range []string{
		`{{ csp_nonce('img') }}`, `{{ csp_nonce(1) }}`, `{{ csp_nonce('script', 'style') }}`,
		`@cspNonce('img')`, `@cspNonce(1)`, `@cspNonce('script', 'style')`,
	} {
		if _, err := engine.RenderString(template, nil, goblade.WithContext(ctx)); !errors.Is(err, secureheaders.ErrInvalidNonce) {
			t.Errorf("%s: got %v, want ErrInvalidNonce", template, err)
		}
	}
}
