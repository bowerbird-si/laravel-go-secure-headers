package laravelsecureheaders_test

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/bowerbird-si/laravel-go-secure-headers"
	"github.com/bowerbird-si/laravel-go-secure-headers/laravelsecureheaders"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestDefaultHeadersAcrossResponseTypes(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "payload.bin")
	payload := []byte{0, 1, 2, 255}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelsecureheaders.New()},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			route.Get("/text", func(*web.Request) *web.Response { return web.Text("test") })
			route.Get("/json", func(*web.Request) *web.Response { return web.JSON(map[string]string{"value": "test"}) })
			route.Get("/html", func(*web.Request) *web.Response { return web.HTML("<p>test</p>") })
			route.Get("/download", func(*web.Request) *web.Response { return web.Download(path, "payload.bin") })
		}},
	})

	policy, err := secureheaders.New(secureheaders.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	for route, body := range map[string]string{
		"/text": "test", "/json": `{"value":"test"}`, "/html": "<p>test</p>", "/download": string(payload),
	} {
		res := app.Get(route).AssertOK()
		for _, header := range policy.Headers() {
			res.AssertHeader(header.Name, header.Value)
		}
		if res.Body != body {
			t.Errorf("%s: body %q, want %q", route, res.Body, body)
		}
		if route == "/download" {
			res.AssertHeaderContains("Content-Disposition", "attachment")
		}
	}
}

func TestGlobalRegistrationAndRouteOverride(t *testing.T) {
	t.Parallel()
	strict, err := secureheaders.New(secureheaders.Config{
		XFrameOptions: "deny",
		CSP: secureheaders.CSPConfig{Enable: true, Directives: []secureheaders.CSPDirective{
			{Name: "default-src", None: true},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		frame     string
		overwrite bool
		want      string
	}{
		{name: "disabled"},
		{name: "configured", frame: "deny", want: "DENY"},
		{name: "overwrite", frame: "sameorigin", overwrite: true, want: "sameorigin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			app := laraveltest.New(t, laravel.Options{
				Packages: []laravel.Package{laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
					cfg.Policy.XFrameOptions = tc.frame
					cfg.Policy.OverwriteExisting = tc.overwrite
					cfg.Policy.CSP.Directives = []secureheaders.CSPDirective{{Name: "default-src", Self: true}}
				})},
				Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
					route.Get("/default", func(*web.Request) *web.Response { return web.Text("test") })
					route.Get("/custom", func(*web.Request) *web.Response {
						return web.HTML("<p>test</p>").WithHeader("X-Frame-Options", "DENY").WithHeader("Server", "example.test")
					}).Middleware(web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
						return next(r).WithHeader("X-Powered-By", "example.test")
					}))
					route.Get("/strict", func(r *web.Request) *web.Response {
						nonce, err := laravelsecureheaders.Nonce(r)
						if err != nil {
							return web.Fail(err)
						}
						return web.Text(nonce).WithHeader("Server", "example.test")
					}).Middleware(laravelsecureheaders.Middleware{Policy: strict})
				}},
			})
			global := app.Get("/default").AssertOK()
			if tc.frame == "" {
				global.AssertHeaderMissing("X-Frame-Options")
			} else {
				global.AssertHeader("X-Frame-Options", tc.frame)
			}
			custom := app.Get("/custom").AssertOK().AssertHeaderMissing("Server").AssertHeaderMissing("X-Powered-By")
			if tc.want == "" {
				custom.AssertHeader("X-Frame-Options", "DENY")
			} else {
				custom.AssertHeader("X-Frame-Options", tc.want)
			}
			restricted := app.Get("/strict").AssertOK()
			restricted.AssertHeader("X-Frame-Options", "deny").
				AssertHeader("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+restricted.Body+"'").
				AssertHeader("Server", "example.test").
				AssertHeaderMissing("X-Content-Type-Options")
		})
	}
}

func TestAttachGlobalCanBeDisabled(t *testing.T) {
	t.Parallel()
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelsecureheaders.New()},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			test := func(*web.Request) *web.Response { return web.Text("test") }
			route.Get("/default", test)
			route.Get("/manual", test).Middleware(laravelsecureheaders.Middleware{})
		}},
	}, laraveltest.Env(map[string]string{"SECURE_HEADERS_ATTACH_GLOBAL": "OFf"}))
	app.Get("/default").AssertOK().AssertHeader("X-Frame-Options", "SAMEORIGIN")
	app.Get("/manual").AssertOK().AssertHeader("X-Frame-Options", "sameorigin")
}

func TestNoncesInHandlersAndNativeViews(t *testing.T) {
	t.Parallel()
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelsecureheaders.New()},
		Views: fstest.MapFS{"page.html": {Data: []byte(
			`<script nonce="{{.}}"></script><script nonce="{{csp_nonce "script"}}"></script><script nonce="{{csp_nonce}}"></script><style nonce="{{csp_nonce "style"}}"></style>`,
		)}},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			route.Get("/", func(r *web.Request) *web.Response {
				nonce, err := laravelsecureheaders.Nonce(r.Context())
				if err != nil {
					return web.Fail(err)
				}
				return web.View("page", nonce)
			})
		}},
	})

	attrs := regexp.MustCompile(`nonce="([^"]+)"`)
	var seen sync.Map
	check := func(t *testing.T) {
		t.Helper()
		res := app.Get("/").AssertOK()
		matches := attrs.FindAllStringSubmatch(res.Body, -1)
		if len(matches) != 4 {
			t.Fatalf("want four nonce attributes, got %q", res.Body)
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
			"script-src "+strings.Join(tokens[:3], " ")+"; style-src "+tokens[3])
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

func TestNonceRemovalAndLimits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		limit   int
		allowed int
	}{{0, 0}, {1, 1}, {-1, 64}} {
		t.Run(fmt.Sprint(tc.limit), func(t *testing.T) {
			t.Parallel()
			app := laraveltest.New(t, laravel.Options{
				Packages: []laravel.Package{laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
					cfg.MaxNonces = tc.limit
				})},
				Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
					route.Get("/", func(r *web.Request) *web.Response {
						first, err := laravelsecureheaders.Nonce(r)
						if tc.allowed == 0 || err != nil {
							return web.Fail(err)
						}
						if err := laravelsecureheaders.RemoveNonce(r, secureheaders.NonceTargetScript, first); err != nil {
							return web.Fail(err)
						}
						store, _ := secureheaders.NonceStoreFrom(r)
						headers, err := laravelsecureheaders.From(r).HeadersWithNonces(store)
						if err != nil {
							return web.Fail(err)
						}
						for _, header := range headers {
							if strings.Contains(header.Value, "'nonce-"+first+"'") {
								return web.Fail(errors.New("removed script nonce is still present"))
							}
						}
						second, err := laravelsecureheaders.CSPNonce(r, "style")
						if err != nil {
							return web.Fail(err)
						}
						laravelsecureheaders.ClearNonces(r)
						for range tc.allowed {
							if _, err := laravelsecureheaders.Nonce(r); err != nil {
								return web.Fail(err)
							}
						}
						if _, err := laravelsecureheaders.Nonce(r); !errors.Is(err, secureheaders.ErrInvalidNonce) {
							return web.Fail(errors.New("nonce limit was not enforced"))
						}
						return web.Text(first + " " + second)
					})
				}},
			})
			for range 2 {
				res := app.Get("/")
				if tc.allowed == 0 {
					if res.Status != http.StatusInternalServerError || !errors.Is(res.Cause, secureheaders.ErrInvalidNonce) {
						t.Fatalf("expected disabled generation to fail, status %d, cause %v", res.Status, res.Cause)
					}
					continue
				}
				res.AssertOK()
				csp := res.Header.Get("Content-Security-Policy")
				if got := strings.Count(csp, "'nonce-"); got != tc.allowed {
					t.Fatalf("unexpected CSP nonce count %d", got)
				}
				for _, removed := range strings.Fields(res.Body) {
					if strings.Contains(csp, "'nonce-"+removed+"'") {
						t.Errorf("removed nonce %q is still present in CSP", removed)
					}
				}
			}
		})
	}
}

func TestRegistrationFailsClosed(t *testing.T) {
	t.Parallel()
	const generated = "dGVzdA=="
	generator := func(cfg *laravelsecureheaders.Config) {
		cfg.NonceGenerator = func() (string, error) { return generated, nil }
	}
	t.Run("testing", func(t *testing.T) {
		t.Parallel()
		app := laraveltest.New(t, laravel.Options{
			Packages: []laravel.Package{laravelsecureheaders.New(generator)},
			Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/", func(r *web.Request) *web.Response {
					nonce, err := laravelsecureheaders.Nonce(r)
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(nonce)
				})
			}},
		})
		app.Get("/").AssertOK().AssertSee(generated).
			AssertHeader("Content-Security-Policy", "script-src 'nonce-"+generated+"'")
	})
	for _, tc := range []struct {
		name string
		env  map[string]string
		pkg  *laravelsecureheaders.Package
		want string
	}{
		{name: "production", env: map[string]string{"APP_ENV": "production"}, pkg: laravelsecureheaders.New(generator), want: "NonceGenerator requires APP_ENV=testing"},
		{name: "local", env: map[string]string{"APP_ENV": "local"}, pkg: laravelsecureheaders.New(generator), want: "NonceGenerator requires APP_ENV=testing"},
		{name: "nil package", want: "Options.Packages[0] is nil"},
		{name: "bad boolean", env: map[string]string{"SECURE_HEADERS_CSP_ENABLE": "(false)"}, pkg: laravelsecureheaders.New(), want: "SECURE_HEADERS_CSP_ENABLE"},
		{name: "bad integer", env: map[string]string{"SECURE_HEADERS_HSTS_MAX_AGE": "large"}, pkg: laravelsecureheaders.New(), want: "SECURE_HEADERS_HSTS_MAX_AGE"},
		{name: "bad header", env: map[string]string{"SECURE_HEADERS_SERVER": "example.test\ninvalid"}, pkg: laravelsecureheaders.New(), want: "control character"},
		{name: "invalid config", pkg: laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
			cfg.Policy.HSTS.Enable = true
			cfg.Policy.HSTS.Preload = true
		}), want: "invalid HSTS preload configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			options := startupOptions(tc.pkg, tc.env)
			app, err := laravel.New(options)
			if err == nil {
				t.Cleanup(func() { _ = app.Close() })
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("startup error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestConfigFileAndOverrides(t *testing.T) {
	t.Parallel()
	const limit = 1 << 20
	policy := `{"x-frame-options":"sameorigin","referrer-policy":"origin","hsts":{"enable":false}}`
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(policy+strings.Repeat(" ", limit-len(policy))), 0o600); err != nil {
		t.Fatal(err)
	}
	oversized := filepath.Join(t.TempDir(), "oversized.json")
	if err := os.WriteFile(oversized, []byte(policy+strings.Repeat(" ", limit+1-len(policy))), 0o600); err != nil {
		t.Fatal(err)
	}

	pkg := laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
		if cfg.Policy.XFrameOptions == "deny" {
			cfg.Policy.XFrameOptions = "DENY"
		}
	})
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			route.Get("/", func(*web.Request) *web.Response { return web.Text("test") })
		}},
	}, laraveltest.Env(map[string]string{
		"SECURE_HEADERS_CONFIG_FILE": path, "SECURE_HEADERS_X_FRAME_OPTIONS": "deny",
		"SECURE_HEADERS_HSTS_ENABLE": "YeS", "SECURE_HEADERS_HSTS_MAX_AGE": "42",
	}))
	app.Get("/").AssertOK().AssertHeader("X-Frame-Options", "DENY").
		AssertHeader("Referrer-Policy", "origin").AssertHeader("Strict-Transport-Security", "max-age=42").
		AssertHeaderMissing("X-Content-Type-Options")

	malformed := filepath.Join(t.TempDir(), "malformed.json")
	if err := os.WriteFile(malformed, []byte(`{"x-frame-options":`), 0o600); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{
		malformed:   "invalid security header configuration JSON",
		oversized:   "configuration exceeds 1 MiB",
		t.TempDir(): "configuration path must be a regular file",
		filepath.Join(t.TempDir(), "missing.json"): "could not open configuration file",
	} {
		app, err := laravel.New(startupOptions(pkg, map[string]string{"SECURE_HEADERS_CONFIG_FILE": file}))
		if err == nil {
			_ = app.Close()
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("startup error = %v, want %q", err, want)
		}
	}
}

func TestServiceLookupAndConfigCopies(t *testing.T) {
	t.Parallel()
	cfg := secureheaders.DefaultConfig()
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelsecureheaders.New(func(c *laravelsecureheaders.Config) { c.Policy = cfg })},
	})
	if got, ok := laravelsecureheaders.Lookup(context.Background()); ok || got != nil {
		t.Fatal("lookup succeeded without an application")
	}
	got, ok := laravelsecureheaders.Lookup(app.Context())
	if !ok || got != laravelsecureheaders.From(app.Context()) {
		t.Fatal("lookup did not return the registered policy")
	}
	registered := laravelsecureheaders.ConfigFrom(app.Context())
	registered.Policy.CSP.Directives[0].Name = "changed"
	cfg.CSP.Directives[0].Name = "changed"
	if name := laravelsecureheaders.ConfigFrom(app.Context()).Policy.CSP.Directives[0].Name; name != "base-uri" {
		t.Errorf("registered directive changed to %q", name)
	}
}

func TestMiddlewareWithoutPackage(t *testing.T) {
	t.Parallel()
	policy, err := secureheaders.New(secureheaders.Config{XFrameOptions: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	app := laraveltest.New(t, laravel.Options{Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
		handler := func(r *web.Request) *web.Response {
			if _, err := laravelsecureheaders.Nonce(r); err != nil {
				return web.Fail(err)
			}
			return &web.Response{Body: []byte("test")}
		}
		route.Get("/missing", handler).Middleware(laravelsecureheaders.Middleware{})
		route.Get("/explicit", handler).Middleware(laravelsecureheaders.Middleware{Policy: policy})
	}}})
	failed := app.Get("/missing")
	if failed.Status != http.StatusInternalServerError || !errors.Is(failed.Cause, secureheaders.ErrInvalidConfig) {
		t.Fatalf("expected missing policy to fail, status %d, cause %v", failed.Status, failed.Cause)
	}
	app.Get("/explicit").AssertOK().AssertHeader("X-Frame-Options", "deny")
}

func TestGlobalMiddlewareCoversEarlyRejections(t *testing.T) {
	t.Parallel()
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV":          "production",
			"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":          "https://example.test",
			"SESSION_DRIVER":   "memory",
			"CACHE_STORE":      "memory",
			"QUEUE_CONNECTION": "sync",
		}),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{
			laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
				cfg.Policy.XFrameOptions = "deny"
				cfg.Policy.HSTS = secureheaders.HSTSConfig{
					Enable:            true,
					MaxAge:            31536000,
					IncludeSubDomains: true,
					Preload:           true,
				}
			}),
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Global.Append(middleware.TrustHosts{Hosts: []string{"example.test"}})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/", func(*web.Request) *web.Response { return web.Text("ok") })
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()

	// Early rejection by TrustHosts must still receive configured security headers.
	req := httptest.NewRequest(http.MethodGet, "https://untrusted.example.com/", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("untrusted host status = %d, want 400", rec.Code)
	}
	if got := rec.Header().Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains; preload" {
		t.Errorf("early rejection HSTS = %q, want preload header", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "deny" {
		t.Errorf("early rejection X-Frame-Options = %q, want deny", got)
	}

	// Normal trusted request also receives configured security headers.
	okReq := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	okRec := httptest.NewRecorder()
	app.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("trusted host status = %d, want 200", okRec.Code)
	}
	if got := okRec.Header().Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains; preload" {
		t.Errorf("trusted host HSTS = %q", got)
	}
}

func TestMiddlewareDoesNotInheritBaseContextNonceStore(t *testing.T) {
	t.Parallel()
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV":          "testing",
			"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":          "https://example.test",
			"SESSION_DRIVER":   "memory",
			"CACHE_STORE":      "memory",
			"QUEUE_CONNECTION": "sync",
		}),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{
			laravelsecureheaders.New(),
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/nonce", func(r *web.Request) *web.Response {
					nonce, err := laravelsecureheaders.Nonce(r)
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(nonce)
				})
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()

	// Seed a shared base context with a pre-existing NonceStore and nonce.
	sharedStore := secureheaders.NewNonceStore()
	leaked, err := sharedStore.Nonce()
	if err != nil {
		t.Fatal(err)
	}
	baseCtx := secureheaders.WithNonceStore(t.Context(), sharedStore)

	run := func() (string, string) {
		req := httptest.NewRequest(http.MethodGet, "https://example.test/nonce", nil).WithContext(baseCtx)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %q", rec.Code, rec.Body.String())
		}
		return rec.Body.String(), rec.Header().Get("Content-Security-Policy")
	}

	n1, csp1 := run()
	n2, csp2 := run()
	if n1 == n2 || n1 == leaked || n2 == leaked {
		t.Fatalf("nonces were not isolated: n1=%q n2=%q leaked=%q", n1, n2, leaked)
	}
	if csp1 != "script-src 'nonce-"+n1+"'" {
		t.Errorf("csp1 = %q, want only n1", csp1)
	}
	if csp2 != "script-src 'nonce-"+n2+"'" {
		t.Errorf("csp2 = %q, want only n2", csp2)
	}
}

func TestSharedCorrelationIDDoesNotShareNoncesAcrossRequests(t *testing.T) {
	t.Parallel()
	var app *laravel.App
	var err error
	app, err = laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV":          "testing",
			"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":          "https://example.test",
			"SESSION_DRIVER":   "memory",
			"CACHE_STORE":      "memory",
			"QUEUE_CONNECTION": "sync",
		}),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{
			laravelsecureheaders.New(),
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/outer", func(r *web.Request) *web.Response {
					outerNonce, err := laravelsecureheaders.Nonce(r)
					if err != nil {
						return web.Fail(err)
					}
					// Dispatch a second request inheriting r.Context() AND the same X-Request-Id.
					innerReq := httptest.NewRequest(http.MethodGet, "https://example.test/inner", nil).WithContext(r.Context())
					innerReq.Header.Set("X-Request-Id", r.Header.Get("X-Request-Id"))
					innerRec := httptest.NewRecorder()
					app.ServeHTTP(innerRec, innerReq)
					if innerRec.Code != http.StatusOK {
						return web.Fail(fmt.Errorf("inner status %d", innerRec.Code))
					}
					return web.Text(outerNonce + "|" + innerRec.Body.String() + "|" + innerRec.Header().Get("Content-Security-Policy"))
				})
				route.Get("/inner", func(r *web.Request) *web.Response {
					innerNonce, err := laravelsecureheaders.Nonce(r)
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(innerNonce)
				})
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()

	req := httptest.NewRequest(http.MethodGet, "https://example.test/outer", nil)
	req.Header.Set("X-Request-Id", "shared-corr-id-123")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("outer status = %d, body = %q", rec.Code, rec.Body.String())
	}
	parts := strings.Split(rec.Body.String(), "|")
	if len(parts) != 3 {
		t.Fatalf("unexpected body %q", rec.Body.String())
	}
	outerNonce, innerNonce, innerCSP := parts[0], parts[1], parts[2]
	if outerNonce == innerNonce {
		t.Fatalf("outer and inner requests shared nonce %q", outerNonce)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != "script-src 'nonce-"+outerNonce+"'" {
		t.Errorf("outer CSP = %q, want only outer nonce %q", got, outerNonce)
	}
	if innerCSP != "script-src 'nonce-"+innerNonce+"'" {
		t.Errorf("inner CSP = %q, want only inner nonce %q", innerCSP, innerNonce)
	}
}

func startupOptions(pkg *laravelsecureheaders.Package, env map[string]string) laravel.Options {
	vars := map[string]string{
		"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"APP_URL":          "https://example.test",
		"SESSION_DRIVER":   "memory",
		"CACHE_STORE":      "memory",
		"QUEUE_CONNECTION": "sync",
	}
	maps.Copy(vars, env)
	return laravel.Options{
		Env:      config.NewEnv(vars),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{pkg},
	}
}
