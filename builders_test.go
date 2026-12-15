// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import (
	"errors"
	"strings"
	"testing"
)

func TestStrictTransportSecurityBuilder(t *testing.T) {
	for _, tc := range []struct {
		config HSTSConfig
		want   string
		err    error
	}{
		{HSTSConfig{MaxAge: 1440}, "", nil},
		{HSTSConfig{Enable: true, MaxAge: 1440}, "max-age=1440", nil},
		{HSTSConfig{Enable: true, MaxAge: 1440, IncludeSubDomains: true}, "max-age=1440; includeSubDomains", nil},
		{HSTSConfig{Enable: true, MaxAge: 1440, Preload: true}, "", ErrInvalidHSTSPreload},
		{HSTSConfig{Enable: true, MaxAge: 1440, IncludeSubDomains: true, Preload: true}, "", ErrInvalidHSTSPreload},
		{HSTSConfig{Enable: true, MaxAge: 31536000, Preload: true}, "", ErrInvalidHSTSPreload},
		{HSTSConfig{Enable: true, MaxAge: 31536000, IncludeSubDomains: true, Preload: true}, "max-age=31536000; includeSubDomains; preload", nil},
		{HSTSConfig{Preload: true}, "", nil},
		{HSTSConfig{Enable: true, MaxAge: -666}, "max-age=0", nil},
	} {
		policy, err := New(Config{HSTS: tc.config})
		if !errors.Is(err, tc.err) {
			t.Fatalf("HSTS %+v: error = %v, want %v", tc.config, err, tc.err)
		}
		if err == nil && policy.HeaderMap()["Strict-Transport-Security"] != tc.want {
			t.Errorf("HSTS %+v: header = %q, want %q", tc.config, policy.HeaderMap()["Strict-Transport-Security"], tc.want)
		}
	}
}

func TestExpectCertificateTransparencyBuilder(t *testing.T) {
	const uri = "https://ct.example.test/report"
	for _, tc := range []struct {
		config ExpectCTConfig
		want   string
	}{
		{ExpectCTConfig{MaxAge: 1440}, ""},
		{ExpectCTConfig{Enable: true, MaxAge: 1440}, "max-age=1440"},
		{ExpectCTConfig{Enable: true, MaxAge: 1440, Enforce: true}, "max-age=1440, enforce"},
		{ExpectCTConfig{Enable: true, MaxAge: 1440, ReportURI: uri}, `max-age=1440, report-uri="` + uri + `"`},
		{ExpectCTConfig{Enable: true, MaxAge: 1440, Enforce: true, ReportURI: uri}, `max-age=1440, enforce, report-uri="` + uri + `"`},
		{ExpectCTConfig{Enable: true, MaxAge: -666}, "max-age=0"},
		{ExpectCTConfig{Enable: true, MaxAge: 86400, ReportURI: "invalid"}, "max-age=86400"},
		{ExpectCTConfig{Enable: true, MaxAge: 86400, ReportURI: uri + `", enforce`}, "max-age=86400"},
	} {
		if got := newPolicy(t, Config{ExpectCT: tc.config}).HeaderMap()["Expect-CT"]; got != tc.want {
			t.Errorf("Expect-CT %+v: header = %q, want %q", tc.config, got, tc.want)
		}
	}
	if got := jsonPolicy(t, `{"expect-ct":{"enable":true,"report-uri":null}}`).HeaderMap()["Expect-CT"]; got != "max-age=2147483648" {
		t.Errorf("Expect-CT with default age and null URI = %q", got)
	}
}

func TestClearSiteDataBuilder(t *testing.T) {
	for _, tc := range []struct {
		config ClearSiteDataConfig
		want   string
	}{
		{ClearSiteDataConfig{All: true}, ""},
		{ClearSiteDataConfig{Enable: true}, ""},
		{ClearSiteDataConfig{Enable: true, All: true, Cache: true}, `"*"`},
		{ClearSiteDataConfig{Enable: true, Cache: true, Storage: true}, `"cache", "storage"`},
		{ClearSiteDataConfig{Enable: true, ClientHints: true, ExecutionContexts: true}, `"clientHints", "executionContexts"`},
	} {
		if got := newPolicy(t, Config{ClearSiteData: tc.config}).HeaderMap()["Clear-Site-Data"]; got != tc.want {
			t.Errorf("Clear-Site-Data %+v: header = %q, want %q", tc.config, got, tc.want)
		}
	}
}

func TestPermissionsPolicyBuilder(t *testing.T) {
	cfg := Config{PermissionsPolicy: PermissionsPolicyConfig{
		Enable: true,
		Directives: []PermissionsDirective{
			{Name: "accelerometer", None: true, Wildcard: true, Self: true},
			{Name: "autoplay", Wildcard: true, Self: true},
			{Name: "camera", Self: true, Origins: []string{
				" https://example.test ", "https://^_^.example.test", "word word", "http://example.test/()",
				`https://example.test/"`, `https://example.test/\`, "https://-test.example", "https://example.test:65536",
				"https://[2001:db8::1]:443", "ftp://example.test", "http://example.test./", "https://example..test",
			}},
			{Name: "usb"},
			{Name: "fullscreen", Self: true, Origins: []string{"word word", "example.test"}},
		},
	}}
	want := `accelerometer=(), autoplay=*, camera=(self "https://example.test" "https://[2001:db8::1]:443" "ftp://example.test" "http://example.test./"), usb=(), fullscreen=(self)`
	if got := newPolicy(t, cfg).HeaderMap()["Permissions-Policy"]; got != want {
		t.Errorf("Permissions-Policy = %q, want %q", got, want)
	}
	cfg.PermissionsPolicy.Enable = false
	if got := newPolicy(t, cfg).HeaderMap()["Permissions-Policy"]; got != "" {
		t.Errorf("disabled Permissions-Policy = %q", got)
	}
	if got := jsonPolicy(t, `{"permissions-policy":{"enable":true,"usb":{"unknown":true}}}`).HeaderMap()["Permissions-Policy"]; got != "usb=()" {
		t.Errorf("missing permission options: got %q", got)
	}
}

func TestStructuredFields(t *testing.T) {
	for _, name := range []string{"", "A", "1a", "a=b", "a,b", "a;b", "a b", `a"b`, `a\b`, "å"} {
		if err := (Config{Reporting: []ReportingEndpoint{{name, "https://example.test"}}}).Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("report name %q: error = %v", name, err)
		}
		if err := (Config{PermissionsPolicy: PermissionsPolicyConfig{Directives: []PermissionsDirective{{Name: name}}}}).Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("feature %q: error = %v", name, err)
		}
	}
	for _, endpoint := range []string{
		"", "//example.test", "example.test", "https://^_^.example.test", "https://example.test/space here",
		`https://example.test/x", another="https://example.test`, `https://example.test/\`, "https://example.test:99999",
	} {
		_, err := New(Config{Reporting: []ReportingEndpoint{{"nel", endpoint}}})
		if !errors.Is(err, ErrInvalidURL) {
			t.Errorf("report URL %q: error = %v", endpoint, err)
		}
	}
}

func TestContentSecurityPolicyBuilder(t *testing.T) {
	const header = "Content-Security-Policy"
	for _, tc := range []struct {
		name, csp, want string
	}{
		{"empty and unknown", `"base-uri":[],"child-src":{},"not-a-directive":{"self":true},"script-src":{"other":true}`, ""},
		{"sandbox", `"sandbox":{"enable":true,"allow-scripts":true,"allow-unrecognized":true}`, "sandbox allow-scripts"},
		{"empty sandbox", `"sandbox":{"enable":true}`, "sandbox"},
		{"trusted sink", `"require-trusted-types-for":{"script":true}`, "require-trusted-types-for 'script'"},
		{"empty trusted types", `"trusted-types":{"enable":true}`, "trusted-types"},
		{"named trusted type", `"trusted-types":{"enable":true,"policies":["sample"]}`, "trusted-types sample"},
		{"trusted types priority", `"trusted-types":{"enable":true,"none":true,"allow-duplicates":true,"policies":["sample"]}`, "trusted-types 'none'"},
		{"report to", `"report-to":"csp-report"`, "report-to csp-report"},
		{"none priority", `"frame-ancestors":{"none":true,"self":true,"allow":["https://example.test"]}`, "frame-ancestors 'none'"},
		{"schemes", `"img-src":{"schemes":["https","blob:"," data ","A+1-."]}`, "img-src https: blob: data: A+1-.:"},
		{"nonces", `"img-src":{"nonces":["invalid-nonce?","Q Q==","QR==","QQ=","","Q","QQ===","QQ_","QQ==","YWI","////"]}`, "img-src 'nonce-QQ==' 'nonce-YWI' 'nonce-////'"},
		{"hashes", `"font-src":{"self":true,"hashes":{"sha777":["YWJj"],"sha512":["YWJj"],"sha256":["invalid-hash","YWI="],"sha384":["YWI"]}},"img-src":{"self":true}`,
			"font-src 'self' 'sha512-YWJj' 'sha256-YWI=' 'sha384-YWI'; img-src 'self'"},
		{"all keywords", `"script-src":{"unsafe-allow-redirects":true,"strict-dynamic":true,"unsafe-hashes":true,
			"self":true,"wasm-unsafe-eval":true,"unsafe-inline":true,"report-sample":true,"unsafe-eval":true}`,
			"script-src 'unsafe-allow-redirects' 'strict-dynamic' 'unsafe-hashes' 'self' 'wasm-unsafe-eval' 'unsafe-inline' 'report-sample' 'unsafe-eval'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := jsonPolicy(t, `{"csp":{"enable":true,`+tc.csp+`}}`).HeaderMap()[header]; got != tc.want {
				t.Errorf("CSP = %q, want %q", got, tc.want)
			}
		})
	}
	cfg := Config{CSP: CSPConfig{Directives: []CSPDirective{{Name: "default-src", Self: true}}}}
	if got := newPolicy(t, cfg).HeaderMap()[header]; got != "" {
		t.Errorf("disabled CSP = %q", got)
	}
	cfg.CSP.Enable = true
	if got := newPolicy(t, cfg).HeaderMap()[header]; got != "default-src 'self'" {
		t.Errorf("enabled CSP = %q", got)
	}
}

func TestCSPTokenRejection(t *testing.T) {
	for _, token := range []string{
		"example.test;script-src", "example.test,script-src", "example.test evil.example.test",
		"example.test\u2003example.test", "'unsafe-inline'", `"example.test"`,
	} {
		cfgs := []CSPConfig{
			{Directives: []CSPDirective{{Name: "default-src", Allow: []string{token}}}},
			{Directives: []CSPDirective{{Name: "default-src", Schemes: []string{token}}}},
			{ReportTo: token},
			{ReportURI: []string{token}},
			{TrustedTypes: TrustedTypesConfig{Policies: []string{token}}},
		}
		for _, csp := range cfgs {
			if err := (Config{CSP: csp}).Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("token %q in %+v: error = %v", token, csp, err)
			}
		}
	}
	for _, scheme := range strings.Fields(".https 2https https:: https:// https_ :") {
		if err := (Config{CSP: CSPConfig{Directives: []CSPDirective{{Name: "img-src", Schemes: []string{scheme}}}}}).Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("scheme %q: error = %v", scheme, err)
		}
	}
}
