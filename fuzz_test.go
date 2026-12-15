package secureheaders

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func FuzzParseConfigJSON(f *testing.F) {
	for _, seed := range []string{
		`{}`, `[]`, `null`, `{"server":null}`, `{"x-power-by":"sample"}`,
		`{"csp":{"enable":true,"script-src":{"self":true,"allow":["https://example.test"]}}}`,
		`{"reporting":{"one":"https://example.test","two":"https://example.com"}}`,
		`{"permissions-policy":{"enable":true,"usb":{"origins":{"3":"https://example.test"}}}}`,
		`{"csp":{"sandbox":{"allow-scripts":true,"enable":true,"allow-forms":true}}}`,
		`{"server":"value\r\n" }`, `{"csp":{"img-src":{"hashes":{"sha256":["\u0000"]}}}}`,
		`{"server":"sample"} []`, `{"hsts":{"enable":true,"preload":true}}`,
		`{"key":` + strings.Repeat("[", 32) + strings.Repeat("]", 32) + "}",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := ParseConfigJSON(data)
		if err != nil {
			return
		}
		if len(data) > maxConfigBytes || !json.Valid(data) || !utf8.Valid(data) {
			t.Fatalf("accepted malformed, non-UTF-8, or oversized input (%d bytes)", len(data))
		}
		policy, err := New(cfg)
		if err != nil {
			t.Fatalf("parsed configuration failed validation: %v", err)
		}
		for _, header := range policy.Headers() {
			if header.Value == "" || hasControl(header.Value) {
				t.Fatalf("invalid value for %s: %q", header.Name, header.Value)
			}
			if header.Name == "NEL" && !json.Valid([]byte(header.Value)) {
				t.Fatalf("invalid NEL JSON: %s", header.Value)
			}
		}
	})
}

func FuzzCSPSerialization(f *testing.F) {
	f.Add("https://example.test", " https ", "YWJj", "QQ==", false)
	f.Add("example.test", "https:", "YWI", "QQ", true)
	f.Add("example.test; script-src *", "https:", "QQ==", "YWI=", false)
	f.Add("'unsafe-inline'", "https:,", "", "Q=", false)
	f.Add("*", "data", "not-base64", "YWJj\r\n", true)
	f.Add("example.test/a,example.test/b", "http", "Q A==", "QR==", false)
	f.Add("example.test/x", "http\x00", "YWJj", "YWJj", false)

	f.Fuzz(func(t *testing.T, source, scheme, nonce, hash string, none bool) {
		cfg := Config{CSP: CSPConfig{Enable: true, Directives: []CSPDirective{{
			Name: "script-src", Self: true, None: none, Allow: []string{source}, Schemes: []string{scheme},
			Hashes: []CSPHashGroup{{Algorithm: "sha256", Values: []string{hash}}}, Nonces: []string{nonce},
		}}}}
		policy, err := New(cfg)
		if err != nil {
			return
		}
		header := policy.HeaderMap()["Content-Security-Policy"]
		if hasControl(header) || strings.ContainsAny(header, ";,\x22") {
			t.Fatalf("isolated directive has invalid delimiters: %q", header)
		}
		if none && header != "script-src 'none'" {
			t.Fatalf("none priority: %q", header)
		}
		for _, token := range strings.Fields(header) {
			if !strings.ContainsRune(token, '\'') || token == "'self'" || token == "'none'" {
				continue
			}
			quoted := strings.Trim(token, "'")
			prefix, payload, ok := strings.Cut(quoted, "-")
			if !ok || (prefix != "nonce" && prefix != "sha256") || !validBase64(payload) || token != "'"+quoted+"'" {
				t.Fatalf("invalid quoted source: %q", token)
			}
		}
	})
}

func FuzzPermissionsPolicyOrigins(f *testing.F) {
	for _, seed := range []string{
		"https://example.test", " ftp://example.test ", "https://[2001:db8::1]:443",
		"https://^_^.example.test", `https://example.test/")`, "https://example.test/\x00",
		`https://example.test/\`, "https://example.test/path has spaces", "https://example.test/(a)",
		"//example.test", "https://test.example:99999",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, origin string) {
		cfg := Config{PermissionsPolicy: PermissionsPolicyConfig{Enable: true, Directives: []PermissionsDirective{{
			Name: "usb", Self: true, Origins: []string{origin},
		}}}}
		policy, err := New(cfg)
		if hasControl(origin) {
			if !errors.Is(err, ErrHeaderInjection) {
				t.Fatalf("control byte in origin, error = %v", err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		header := policy.HeaderMap()["Permissions-Policy"]
		if header == "usb=(self)" {
			return
		}
		value, ok := strings.CutPrefix(header, `usb=(self "`)
		if !ok {
			t.Fatalf("invalid Permissions-Policy shape: %q", header)
		}
		value, ok = strings.CutSuffix(value, `")`)
		if !ok || value != strings.Trim(origin, " ") || strings.ContainsAny(value, "\"\\()") ||
			strings.ContainsFunc(value, unicode.IsSpace) || hasControl(value) {
			t.Fatalf("unsafe quoted origin: %q", header)
		}
	})
}

func FuzzValidateHeaderValue(f *testing.F) {
	for _, seed := range [][]byte{
		nil, []byte("sample"), []byte("two words"), []byte("x\r\ny"), {0}, {0x1f}, {0x7f}, {0x80}, []byte("\t"),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		value := string(data)
		err := validateHeaderValue("value", value)
		want := hasControl(value)
		if want && !errors.Is(err, ErrHeaderInjection) || !want && err != nil {
			t.Fatalf("value %q: control = %t, error = %v", value, want, err)
		}
	})
}

func hasControl(s string) bool {
	return strings.ContainsAny(s, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"+
		"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f")
}
