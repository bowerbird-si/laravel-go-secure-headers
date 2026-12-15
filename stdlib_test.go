package secureheaders_test

import (
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestRootPackageUsesStdlibOnly(t *testing.T) {
	t.Parallel()
	list := exec.CommandContext(t.Context(), "go", "list", "std")
	list.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off")
	data, err := list.Output()
	if err != nil {
		t.Fatal(err)
	}
	standard := make(map[string]bool)
	for _, path := range strings.Fields(string(data)) {
		standard[path] = true
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := token.NewFileSet()
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(files, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil || (!standard[path] && path != "github.com/bowerbird-si/laravel-go-secure-headers/internal/noncehook") {
				t.Errorf("%s imports %s outside the standard library", name, imp.Path.Value)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no production Go sources checked")
	}

	// Adapters share this module. Check dependencies of the root package alone.
	deps := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f",
		"{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
	deps.Env = list.Env
	data, err = deps.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range strings.Fields(string(data)) {
		if pkg != "github.com/bowerbird-si/laravel-go-secure-headers" &&
			pkg != "github.com/bowerbird-si/laravel-go-secure-headers/internal/noncehook" {
			t.Errorf("unexpected non-standard package: %s", pkg)
		}
	}
}
