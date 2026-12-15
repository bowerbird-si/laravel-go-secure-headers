package laravelsecureheaders_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-secure-headers"
	"github.com/bowerbird-si/laravel-go-secure-headers/laravelsecureheaders"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestCookbookHardenedLaravelApp(t *testing.T) {
	t.Parallel()
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{
			laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
				cfg.Policy.XFrameOptions = "deny"
				cfg.Policy.ReferrerPolicy = "strict-origin-when-cross-origin"
				cfg.Policy.HSTS = secureheaders.HSTSConfig{
					Enable:            true,
					MaxAge:            31536000,
					IncludeSubDomains: true,
					Preload:           true,
				}
				cfg.Policy.CSP = secureheaders.CSPConfig{
					Enable:                  true,
					UpgradeInsecureRequests: true,
					Directives: []secureheaders.CSPDirective{
						{Name: "default-src", Self: true},
						{Name: "object-src", None: true},
						{Name: "frame-ancestors", None: true},
					},
				}
			}),
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/", func(*web.Request) *web.Response {
					return web.Text("ready")
				})
			},
		},
	})

	app.Get("/").
		AssertOK().
		AssertHeader("X-Frame-Options", "deny").
		AssertHeader("Referrer-Policy", "strict-origin-when-cross-origin").
		AssertHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload").
		AssertHeader("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests")
}

func TestCookbookRoutePolicyOverride(t *testing.T) {
	t.Parallel()
	widgetCfg := secureheaders.DefaultConfig()
	widgetCfg.XFrameOptions = ""
	widgetCfg.CSP = secureheaders.CSPConfig{
		Enable: true,
		Directives: []secureheaders.CSPDirective{
			{Name: "frame-ancestors", Allow: []string{"https://partner.example.com"}},
		},
	}
	widgetPolicy, err := secureheaders.New(widgetCfg)
	if err != nil {
		t.Fatal(err)
	}

	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{
			laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
				cfg.Policy.XFrameOptions = "deny"
			}),
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/", func(*web.Request) *web.Response {
					return web.Text("home")
				})
				route.Get("/widget", func(*web.Request) *web.Response {
					return web.HTML("<p>widget</p>")
				}).Middleware(laravelsecureheaders.Middleware{Policy: widgetPolicy})
			},
		},
	})

	app.Get("/").AssertOK().AssertHeader("X-Frame-Options", "deny")
	app.Get("/widget").
		AssertOK().
		AssertHeaderMissing("X-Frame-Options").
		AssertHeader("Content-Security-Policy", "frame-ancestors https://partner.example.com")
}

func TestCookbookStandaloneNetHTTP(t *testing.T) {
	t.Parallel()
	policy, err := secureheaders.New(secureheaders.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	handler := policy.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "internal-proxy")
		w.Header().Set("X-Powered-By", "internal-stack")
		nonce, err := secureheaders.Nonce(r.Context())
		if err != nil {
			http.Error(w, "nonce failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<script nonce="%s"></script>`, nonce)
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Server") != "" || rec.Header().Get("X-Powered-By") != "" {
		t.Fatalf("expected Server and X-Powered-By removed, got %v", rec.Header())
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.HasPrefix(csp, "script-src 'nonce-") {
		t.Fatalf("CSP = %q, want script-src nonce", csp)
	}
	nonce := strings.TrimSuffix(strings.TrimPrefix(csp, "script-src 'nonce-"), "'")
	if wantBody := fmt.Sprintf(`<script nonce="%s"></script>`, nonce); rec.Body.String() != wantBody {
		t.Fatalf("body = %q, want %q", rec.Body.String(), wantBody)
	}
}
