package laravelsecureheaders_test

import (
	"fmt"
	"net/http/httptest"

	"github.com/bowerbird-si/laravel-go-secure-headers/laravelsecureheaders"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func ExampleNew() {
	options := startupOptions(laravelsecureheaders.New(func(cfg *laravelsecureheaders.Config) {
		cfg.Policy.XFrameOptions = "deny"
	}), map[string]string{"APP_ENV": "testing"})
	options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		route.Get("/", func(*web.Request) *web.Response { return web.Text("test") })
	}
	app, err := laravel.New(options)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer app.Close()

	res := httptest.NewRecorder()
	app.ServeHTTP(res, httptest.NewRequest("GET", "https://example.test/", nil))
	fmt.Println(res.Header().Get("X-Frame-Options"))
	// Output: deny
}
