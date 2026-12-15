package secureheaders_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-secure-headers"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(secureheaders.Version != "")
	// Output: true
}
