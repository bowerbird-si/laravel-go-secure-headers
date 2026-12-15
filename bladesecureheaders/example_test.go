package bladesecureheaders_test

import (
	"context"
	"fmt"
	"html"
	"strings"

	"github.com/bowerbird-si/goblade"
	"github.com/bowerbird-si/laravel-go-secure-headers"
	"github.com/bowerbird-si/laravel-go-secure-headers/bladesecureheaders"
)

func ExampleOptions() {
	engine := goblade.NewEnvironment(bladesecureheaders.Options()...)
	store := secureheaders.NewNonceStore()
	ctx := secureheaders.WithNonceStore(context.Background(), store)
	nonce, err := engine.RenderString(`@cspNonce('script')`, nil, goblade.WithContext(ctx))
	if err != nil {
		fmt.Println(err)
		return
	}
	policy, err := secureheaders.New(secureheaders.DefaultConfig())
	if err != nil {
		fmt.Println(err)
		return
	}
	headers, err := policy.HeadersWithNonces(store)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, header := range headers {
		if header.Name == "Content-Security-Policy" {
			fmt.Println(strings.Contains(header.Value, "'nonce-"+html.UnescapeString(nonce)+"'"))
		}
	}
	// Output: true
}
