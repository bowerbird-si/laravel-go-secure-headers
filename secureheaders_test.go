// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import (
	"bytes"
	"errors"
	"math"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func newPolicy(t *testing.T, cfg Config) *SecureHeaders {
	t.Helper()
	policy, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func jsonPolicy(t *testing.T, data string) *SecureHeaders {
	t.Helper()
	policy, err := FromJSON([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestVersion(t *testing.T) {
	if Version == "" {
		t.Fatal("Version is empty")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.ClearSiteData.header() != "" || !cfg.ClearSiteData.Cache || !cfg.ClearSiteData.ClientHints ||
		!cfg.ClearSiteData.Cookies || !cfg.ClearSiteData.Storage || !cfg.ClearSiteData.ExecutionContexts ||
		cfg.ClearSiteData.All || cfg.HSTS != (HSTSConfig{MaxAge: 31536000}) ||
		cfg.ExpectCT != (ExpectCTConfig{MaxAge: 2147483648}) ||
		cfg.NEL != (NELConfig{MaxAge: 86400, FailureFraction: 1}) || len(cfg.Reporting) != 0 ||
		!cfg.RemoveXPoweredBy || !cfg.RemoveServerHeader || cfg.OverwriteExisting {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	const permissions = "accelerometer=(self), ambient-light-sensor=(self), attribution-reporting=*, autoplay=(self), " +
		"bluetooth=(self), browsing-topics=*, camera=(self), compute-pressure=(self), cross-origin-isolated=(self), " +
		"display-capture=(self), document-domain=*, encrypted-media=(self), fullscreen=(self), gamepad=(self), " +
		"geolocation=(self), gyroscope=(self), hid=(self), identity-credentials-get=(self), idle-detection=(self), " +
		"local-fonts=(self), magnetometer=(self), microphone=(self), midi=(self), otp-credentials=(self), payment=(self), " +
		"picture-in-picture=*, publickey-credentials-create=(self), publickey-credentials-get=(self), screen-wake-lock=(self), " +
		"serial=(self), speaker-selection=(self), storage-access=*, usb=(self), web-share=(self), window-management=(self), " +
		"xr-spatial-tracking=(self)"
	want := []Header{
		{"Permissions-Policy", permissions},
		{"X-Content-Type-Options", "nosniff"},
		{"X-Download-Options", "noopen"},
		{"X-Frame-Options", "sameorigin"},
		{"X-Permitted-Cross-Domain-Policies", "none"},
		{"Referrer-Policy", "no-referrer"},
		{"Cross-Origin-Embedder-Policy", "unsafe-none"},
		{"Cross-Origin-Opener-Policy", "unsafe-none"},
		{"Cross-Origin-Resource-Policy", "cross-origin"},
	}
	if got := newPolicy(t, cfg).Headers(); !slices.Equal(got, want) {
		t.Fatalf("default headers = %#v, want %#v", got, want)
	}
	if !cfg.CSP.Enable || cfg.CSP.ReportOnly || cfg.CSP.Sandbox.Enable || cfg.CSP.TrustedTypes.Enable ||
		cfg.CSP.RequireTrustedTypesFor.Script || cfg.CSP.BlockAllMixedContent || cfg.CSP.UpgradeInsecureRequests ||
		cfg.CSP.ReportTo != "" || len(cfg.CSP.ReportURI) != 0 {
		t.Fatalf("unexpected CSP defaults: %+v", cfg.CSP)
	}
	var names []string
	for _, directive := range cfg.CSP.Directives {
		names = append(names, directive.Name)
	}
	wantNames := strings.Fields("base-uri child-src connect-src default-src fenced-frame-src font-src form-action " +
		"frame-ancestors frame-src img-src manifest-src media-src object-src prefetch-src script-src script-src-attr " +
		"script-src-elem style-src style-src-attr style-src-elem worker-src")
	if !slices.Equal(names, wantNames) {
		t.Fatalf("default CSP directives = %v, want %v", names, wantNames)
	}
}

func TestConfigClone(t *testing.T) {
	cfg, err := ParseConfigJSON([]byte(`{
		"clear-site-data":{"enable":true,"storage":true,"cache":true},
		"reporting":{"csp":"https://example.test/report"},
		"permissions-policy":{"enable":true,"camera":{"origins":["https://example.test"]}},
		"csp":{"enable":true,"script-src":{"self":true,"allow":["example.test"],"schemes":["https"],
			"hashes":{"sha256":["YWJj"]},"nonces":["YWJj"]},
			"sandbox":{"enable":true,"allow-forms":true},
			"report-uri":["/report"],"trusted-types":{"enable":true,"policies":["sample"]}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	policy := newPolicy(t, cfg)
	clone := cfg.Clone()
	if !reflect.DeepEqual(clone, cfg) {
		t.Fatal("clone differs before mutation")
	}
	change := func(c *Config) {
		c.Reporting[0].URL = "https://other.example.test/report"
		c.PermissionsPolicy.Directives[0].Origins[0] = "https://other.example.test"
		c.CSP.ReportURI[0] = "/other"
		c.CSP.TrustedTypes.Policies[0] = "other"
		c.CSP.Directives[0].Name = "style-src"
		c.CSP.Directives[0].Allow[0] = "other.example.test"
		c.CSP.Directives[0].Schemes[0] = "ftp"
		c.CSP.Directives[0].Nonces[0] = "ZGVm"
		c.CSP.Directives[0].Hashes[0].Values[0] = "ZGVm"
		c.CSP.Directives[0].Hashes[0].Algorithm = "sha384"
		c.CSP.Directives[0].keywordOrder[0] = "report-sample"
		c.CSP.Sandbox.order[0] = "allow-modals"
		c.ClearSiteData.order[0] = "cache"
	}
	change(&clone)
	if !reflect.DeepEqual(cfg, policy.cfg) {
		t.Fatal("mutating clone changed original")
	}
	want := policy.Headers()
	change(&cfg)
	if !slices.Equal(want, policy.Headers()) {
		t.Fatal("mutating input changed constructed policy")
	}
	mutable := policy.HeaderMap()
	delete(mutable, "Content-Security-Policy")
	if policy.HeaderMap()["Content-Security-Policy"] == "" {
		t.Fatal("HeaderMap shared internal state")
	}
}

func TestHeaderOrderAndPHPJSON(t *testing.T) {
	policy := jsonPolicy(t, `{
		"reporting":{"nel":"https://example.test/nel","csp":"https://example.test/csp"},
		"csp":{"enable":true,"report-only":true,
			"style-src":{"report-sample":true,"unsafe-inline":true,"self":true,"allow":["style.example.test"]},
			"script-src":{"none":true,"self":true},"default-src":{"self":true},
			"sandbox":{"allow-scripts":true,"enable":true,"allow-forms":true},
			"require-trusted-types-for":{"script":true},"trusted-types":{"enable":true,"allow-duplicates":true,"policies":["p1","p2"]},
			"block-all-mixed-content":true,"upgrade-insecure-requests":true,"report-to":"csp",
			"report-uri":["/report","https://example.test/report"]},
		"permissions-policy":{"enable":true,"usb":{"origins":[" https://example.test ","https://a.example.test"]},
			"camera":{"self":true,"origins":["http://example.test"]},"battery":{"*":true},"autoplay":{"none":true}},
		"hsts":{"enable":true,"max-age":31536000,"include-sub-domains":true,"preload":true},
		"expect-ct":{"enable":true,"max-age":1440,"enforce":true,"report-uri":"https://example.test/ct"},
		"clear-site-data":{"enable":true,"storage":true,"cache":true,"clientHints":true},
		"nel":{"enable":true,"report-to":"nel","max-age":86400,"include-subdomains":true,"success-fraction":0.0,"failure-fraction":0.01},
		"x-content-type-options":"nosniff","x-dns-prefetch-control":"off","x-download-options":"noopen","x-frame-options":"sameorigin",
		"x-permitted-cross-domain-policies":"none","x-powered-by":"sample","x-xss-protection":"1; mode=block",
		"referrer-policy":"no-referrer","server":"sample","cross-origin-embedder-policy":"require-corp",
		"cross-origin-opener-policy":"same-origin","cross-origin-resource-policy":"same-origin"
	}`)
	want := []Header{
		{"Reporting-Endpoints", `nel="https://example.test/nel", csp="https://example.test/csp"`},
		{"Content-Security-Policy-Report-Only", "style-src 'report-sample' 'unsafe-inline' 'self' style.example.test; " +
			"script-src 'none'; default-src 'self'; sandbox allow-scripts allow-forms; require-trusted-types-for 'script'; " +
			"trusted-types p1 p2 'allow-duplicates'; block-all-mixed-content; upgrade-insecure-requests; report-to csp; " +
			"report-uri /report https://example.test/report"},
		{"Permissions-Policy", `usb=("https://example.test" "https://a.example.test"), camera=(self "http://example.test"), battery=*, autoplay=()`},
		{"Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"},
		{"Expect-CT", `max-age=1440, enforce, report-uri="https://example.test/ct"`},
		{"Clear-Site-Data", `"storage", "cache", "clientHints"`},
		{"NEL", `{"report_to":"nel","max_age":86400,"include_subdomains":true,"success_fraction":0.0,"failure_fraction":0.01}`},
		{"X-Content-Type-Options", "nosniff"},
		{"X-DNS-Prefetch-Control", "off"},
		{"X-Download-Options", "noopen"},
		{"X-Frame-Options", "sameorigin"},
		{"X-Permitted-Cross-Domain-Policies", "none"},
		{"X-Powered-By", "sample"},
		{"X-XSS-Protection", "1; mode=block"},
		{"Referrer-Policy", "no-referrer"},
		{"Server", "sample"},
		{"Cross-Origin-Embedder-Policy", "require-corp"},
		{"Cross-Origin-Opener-Policy", "same-origin"},
		{"Cross-Origin-Resource-Policy", "same-origin"},
	}
	if got := policy.Headers(); !slices.Equal(got, want) {
		t.Errorf("headers = %#v, want %#v", got, want)
	}
}

func TestParseConfigJSON(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        map[string]string
	}{
		{"empty PHP array", `[]`, map[string]string{}},
		{"legacy name", `{"x-power-by":"legacy"}`, map[string]string{"X-Powered-By": "legacy"}},
		{"current name", `{"x-power-by":"legacy","x-powered-by":"current"}`, map[string]string{"X-Powered-By": "current"}},
		{"empty string wins over legacy", `{"x-power-by":"legacy","x-powered-by":""}`, map[string]string{}},
		{"null falls back to legacy", `{"x-power-by":"legacy","x-powered-by":null}`, map[string]string{"X-Powered-By": "legacy"}},
		{"null disables", `{"x-download-options":null,"cross-origin-resource-policy":null,"x-frame-options":"sameorigin"}`,
			map[string]string{"X-Frame-Options": "sameorigin"}},
		{"empty sections", `{"reporting":[],"csp":[],"hsts":[],"expect-ct":[],"nel":[],"permissions-policy":[],"clear-site-data":[]}`, map[string]string{}},
		{"PHP sparse lists", `{"csp":{"enable":true,"img-src":{"allow":{"4":"a.example.test","2":"b.example.test"}}}}`,
			map[string]string{"Content-Security-Policy": "img-src a.example.test b.example.test"}},
		{"duplicate keeps original position", `{"reporting":{"a":"https://example.test/a","b":"https://example.test/b","a":"https://example.test/c"}}`,
			map[string]string{"Reporting-Endpoints": `a="https://example.test/c", b="https://example.test/b"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := jsonPolicy(t, tc.input).HeaderMap(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("headers = %v, want %v", got, tc.want)
			}
		})
	}
	for _, data := range [][]byte{
		nil, []byte(`{`), []byte(`{} {}`), []byte(`null`), []byte(`true`), []byte(`[1]`),
		[]byte(`{"server":true}`), []byte(`{"nel":{"max-age":1.5}}`),
		[]byte(`{"csp":{"img-src":{"allow":false}}}`),
		[]byte(`{"permissions-policy":{"camera":7}}`),
		[]byte(`{"reporting":{"csp":true}}`),
		bytes.Repeat([]byte(" "), maxConfigBytes+1),
		[]byte(`{"extra":` + strings.Repeat("[", maxConfigDepth) + strings.Repeat("]", maxConfigDepth) + "}"),
		{0xff},
	} {
		if _, err := ParseConfigJSON(data); !errors.Is(err, ErrInvalidJSON) {
			t.Errorf("size %d: error = %v, want ErrInvalidJSON", len(data), err)
		}
	}
	d := append([]byte("{}"), bytes.Repeat([]byte(" "), maxConfigBytes-2)...)
	if _, err := ParseConfigJSON(d); err != nil {
		t.Errorf("configuration at byte limit: %v", err)
	}
	for _, raw := range []string{
		`{"server":"sample\r\n" }`, `{"csp":{"bad\u0000":true}}`, `{"reporting":{"csp":"https://example.com/\u007f"}}`,
	} {
		if _, err := ParseConfigJSON([]byte(raw)); !errors.Is(err, ErrHeaderInjection) {
			t.Errorf("error = %v, want ErrHeaderInjection", err)
		}
	}
}

func TestApplyHeaders(t *testing.T) {
	cfg := DefaultConfig()
	h := http.Header{
		"X-Frame-Options": {"DENY", "sameorigin"},
		"Referrer-Policy": {""},
		"content-type":    {"text/plain"},
		"x-powered-by":    {"sample"},
		"server":          {"sample"},
	}
	if err := newPolicy(t, cfg).Apply(h, nil); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"X-Frame-Options": {"DENY", "sameorigin"}, "Referrer-Policy": {""},
		"content-type": {"text/plain"}, "X-Content-Type-Options": {"nosniff"},
	}
	for name, values := range want {
		if !slices.Equal(h[name], values) {
			t.Errorf("%s = %v, want %v", name, h[name], values)
		}
	}
	raw := map[string][]string(h)
	if _, found := raw["server"]; found {
		t.Error("Server remained")
	}
	if _, found := raw["x-powered-by"]; found {
		t.Error("X-Powered-By remained")
	}
	cfg.OverwriteExisting = true
	cfg.Server = "example"
	cfg.XPoweredBy = "sample"
	raw["x-frame-options"] = []string{"deny"}
	if err := newPolicy(t, cfg).Apply(h, nil); err != nil {
		t.Fatal(err)
	}
	if h.Get("X-Frame-Options") != "sameorigin" || h.Get("Server") != "example" || h.Get("X-Powered-By") != "sample" {
		t.Errorf("headers after overwrite: %v", h)
	}
	if _, found := raw["x-frame-options"]; found {
		t.Errorf("duplicate case variant survived overwrite: %v", h)
	}
	h.Set("Server", "example")
	h.Set("X-Powered-By", "sample")
	if err := newPolicy(t, Config{}).Apply(h, nil); err != nil {
		t.Fatal(err)
	}
	if h.Get("Server") != "example" || h.Get("X-Powered-By") != "sample" {
		t.Errorf("removal happened with flags disabled: %v", h)
	}
	if err := newPolicy(t, cfg).Apply(nil, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("nil destination error = %v", err)
	}
}

func TestHeaderInjection(t *testing.T) {
	fields := []struct {
		name string
		set  func(*Config, string)
	}{
		{"server", func(c *Config, v string) { c.Server = v }},
		{"misc", func(c *Config, v string) { c.ReferrerPolicy = v }},
		{"expect-ct", func(c *Config, v string) { c.ExpectCT.ReportURI = v }},
		{"nel", func(c *Config, v string) { c.NEL.ReportTo = v }},
		{"reporting name", func(c *Config, v string) { c.Reporting = []ReportingEndpoint{{v, "https://example.test"}} }},
		{"reporting URL", func(c *Config, v string) { c.Reporting = []ReportingEndpoint{{"nel", v}} }},
		{"permissions name", func(c *Config, v string) { c.PermissionsPolicy.Directives = []PermissionsDirective{{Name: v}} }},
		{"permissions origin", func(c *Config, v string) {
			c.PermissionsPolicy.Directives = []PermissionsDirective{{Name: "usb", None: true, Origins: []string{v}}}
		}},
		{"csp source", func(c *Config, v string) {
			c.CSP.Directives = []CSPDirective{{Name: "default-src", None: true, Allow: []string{v}}}
		}},
		{"csp scheme", func(c *Config, v string) {
			c.CSP.Directives = []CSPDirective{{Name: "default-src", Schemes: []string{v}}}
		}},
		{"csp nonce", func(c *Config, v string) {
			c.CSP.Directives = []CSPDirective{{Name: "default-src", Nonces: []string{v}}}
		}},
		{"csp hash", func(c *Config, v string) {
			c.CSP.Directives = []CSPDirective{{Name: "default-src", Hashes: []CSPHashGroup{{"sha777", []string{v}}}}}
		}},
		{"csp hash algorithm", func(c *Config, v string) {
			c.CSP.Directives = []CSPDirective{{Name: "default-src", Hashes: []CSPHashGroup{{v, nil}}}}
		}},
		{"csp directive", func(c *Config, v string) { c.CSP.Directives = []CSPDirective{{Name: v}} }},
		{"csp report-to", func(c *Config, v string) { c.CSP.ReportTo = v }},
		{"csp report-uri", func(c *Config, v string) { c.CSP.ReportURI = []string{v} }},
		{"csp policy", func(c *Config, v string) { c.CSP.TrustedTypes.Policies = []string{v} }},
	}
	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			for b := byte(0); b <= 0x7f; b++ {
				if b >= 0x20 && b != 0x7f {
					continue
				}
				var cfg Config
				field.set(&cfg, "example"+string(b))
				policy, err := New(cfg)
				var typed *Error
				if policy != nil || !errors.Is(err, ErrHeaderInjection) || !errors.As(err, &typed) || typed.Field == "" {
					t.Errorf("control %02x: policy = %v, error = %v", b, policy, err)
				}
			}
		})
	}
}

func TestNEL(t *testing.T) {
	cfg := DefaultConfig()
	cfg.NEL.Enable = true
	if got := newPolicy(t, cfg).HeaderMap()["NEL"]; got != "" {
		t.Errorf("NEL without report-to = %q", got)
	}
	cfg.NEL.ReportTo = "nel"
	if got := newPolicy(t, cfg).HeaderMap()["NEL"]; got != `{"report_to":"nel","max_age":86400,"include_subdomains":false,"success_fraction":0.0,"failure_fraction":1.0}` {
		t.Errorf("enabled NEL = %q", got)
	}
	cfg.NEL.ReportTo = "é/<\"\\🙂"
	cfg.NEL.SuccessFraction = math.Copysign(0, -1)
	cfg.NEL.FailureFraction = 0.00001
	if got := newPolicy(t, cfg).HeaderMap()["NEL"]; got != `{"report_to":"\u00e9\/<\"\\\ud83d\ude42","max_age":86400,"include_subdomains":false,"success_fraction":-0.0,"failure_fraction":1.0e-5}` {
		t.Errorf("escaped NEL = %q", got)
	}
	for _, nel := range []NELConfig{
		{MaxAge: -1}, {SuccessFraction: -0.01}, {FailureFraction: 1.01},
		{SuccessFraction: math.NaN()}, {FailureFraction: math.Inf(1)}, {FailureFraction: math.Inf(-1)},
		{ReportTo: "with space"}, {ReportTo: "with\u00a0space"},
	} {
		if err := (Config{NEL: nel}).Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("NEL %+v: error = %v", nel, err)
		}
	}
}
