package secureheaders

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type caseGroupFile struct {
	Group string        `json:"group"`
	Cases []casePayload `json:"cases"`
}

type casePayload struct {
	ID       string          `json:"id"`
	Fn       string          `json:"fn"`
	Base     string          `json:"base"`
	Unset    []string        `json:"unset"`
	Config   json.RawMessage `json:"config"`
	Scenario string          `json:"scenario"`
}

type fixtureGroupFile struct {
	Group string           `json:"group"`
	Cases []fixturePayload `json:"cases"`
}

type fixturePayload struct {
	ID  string          `json:"id"`
	Out json.RawMessage `json:"out"`
}

type headersFixtureOut struct {
	Entries [][2]string       `json:"entries"`
	Headers map[string]string `json:"headers"`
}

type fromFileMissingOut struct {
	Throws               bool   `json:"throws"`
	Exception            string `json:"exception"`
	ContainsDoesNotExist bool   `json:"contains_does_not_exist"`
}

func loadFixtureGroup(t *testing.T, group string) ([]casePayload, map[string]json.RawMessage) {
	t.Helper()
	casesPath := filepath.Join("testdata", "conformance", "cases", group+".json")
	fixturesPath := filepath.Join("testdata", "conformance", "fixtures", group+".json")

	caseBytes, err := os.ReadFile(casesPath)
	if err != nil {
		t.Fatalf("read %s: %v", casesPath, err)
	}
	var cg caseGroupFile
	if err := json.Unmarshal(caseBytes, &cg); err != nil {
		t.Fatalf("unmarshal %s: %v", casesPath, err)
	}

	fixtureBytes, err := os.ReadFile(fixturesPath)
	if err != nil {
		t.Fatalf("read %s: %v", fixturesPath, err)
	}
	var fg fixtureGroupFile
	if err := json.Unmarshal(fixtureBytes, &fg); err != nil {
		t.Fatalf("unmarshal %s: %v", fixturesPath, err)
	}

	byID := make(map[string]json.RawMessage, len(fg.Cases))
	for _, item := range fg.Cases {
		byID[item.ID] = item.Out
	}
	if len(cg.Cases) != len(fg.Cases) {
		t.Fatalf("group %s: %d cases != %d fixtures", group, len(cg.Cases), len(fg.Cases))
	}
	return cg.Cases, byID
}

func defaultPHPConfigObject() jsonObject {
	cfg := DefaultConfig()
	perms := make(jsonObject, 0, len(cfg.PermissionsPolicy.Directives)+1)
	perms = append(perms, jsonField{name: "enable", value: json.RawMessage("true")})
	for _, d := range cfg.PermissionsPolicy.Directives {
		var buf bytes.Buffer
		buf.WriteString(`{"none":false,"*":`)
		if d.Wildcard {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		buf.WriteString(`,"self":`)
		if d.Self {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		buf.WriteString(`,"origins":[]}`)
		perms = append(perms, jsonField{name: d.Name, value: buf.Bytes()})
	}

	csp := jsonObject{
		{name: "enable", value: json.RawMessage("true")},
		{name: "report-only", value: json.RawMessage("false")},
		{name: "report-to", value: json.RawMessage(`""`)},
		{name: "report-uri", value: json.RawMessage(`[]`)},
		{name: "block-all-mixed-content", value: json.RawMessage("false")},
		{name: "upgrade-insecure-requests", value: json.RawMessage("false")},
	}
	for _, name := range cspDirectiveNames {
		if name == "script-src" {
			csp = append(csp, jsonField{
				name:  name,
				value: json.RawMessage(`{"none":false,"self":false,"report-sample":false,"allow":[],"schemes":[],"unsafe-inline":false,"unsafe-eval":false,"wasm-unsafe-eval":false,"unsafe-hashes":false,"strict-dynamic":false,"hashes":{"sha256":[],"sha384":[],"sha512":[]}}`),
			})
		} else {
			csp = append(csp, jsonField{name: name, value: json.RawMessage(`{}`)})
		}
	}
	csp = append(csp,
		jsonField{name: "require-trusted-types-for", value: json.RawMessage(`{"script":false}`)},
		jsonField{name: "sandbox", value: json.RawMessage(`{"enable":false,"allow-downloads":false,"allow-forms":false,"allow-modals":false,"allow-orientation-lock":false,"allow-pointer-lock":false,"allow-popups":false,"allow-popups-to-escape-sandbox":false,"allow-presentation":false,"allow-same-origin":false,"allow-scripts":false,"allow-storage-access-by-user-activation":false,"allow-top-navigation":false,"allow-top-navigation-by-user-activation":false,"allow-top-navigation-to-custom-protocols":false}`)},
		jsonField{name: "trusted-types", value: json.RawMessage(`{"enable":false,"none":false,"allow-duplicates":false,"policies":[]}`)},
	)

	return jsonObject{
		{name: "server", value: json.RawMessage(`""`)},
		{name: "x-content-type-options", value: json.RawMessage(`"nosniff"`)},
		{name: "x-dns-prefetch-control", value: json.RawMessage(`""`)},
		{name: "x-download-options", value: json.RawMessage(`"noopen"`)},
		{name: "x-frame-options", value: json.RawMessage(`"sameorigin"`)},
		{name: "x-permitted-cross-domain-policies", value: json.RawMessage(`"none"`)},
		{name: "x-powered-by", value: json.RawMessage(`""`)},
		{name: "x-xss-protection", value: json.RawMessage(`""`)},
		{name: "referrer-policy", value: json.RawMessage(`"no-referrer"`)},
		{name: "cross-origin-embedder-policy", value: json.RawMessage(`"unsafe-none"`)},
		{name: "cross-origin-opener-policy", value: json.RawMessage(`"unsafe-none"`)},
		{name: "cross-origin-resource-policy", value: json.RawMessage(`"cross-origin"`)},
		{name: "clear-site-data", value: json.RawMessage(`{"enable":false,"all":false,"cache":true,"clientHints":true,"cookies":true,"storage":true,"executionContexts":true}`)},
		{name: "hsts", value: json.RawMessage(`{"enable":false,"max-age":31536000,"include-sub-domains":false,"preload":false}`)},
		{name: "reporting", value: json.RawMessage(`[]`)},
		{name: "nel", value: json.RawMessage(`{"enable":false,"report-to":"","max-age":86400,"include-subdomains":false,"success-fraction":0.0,"failure-fraction":1.0}`)},
		{name: "expect-ct", value: json.RawMessage(`{"enable":false,"max-age":2147483648,"enforce":false,"report-uri":null}`)},
		{name: "permissions-policy", value: marshalJSONObject(perms)},
		{name: "csp", value: marshalJSONObject(csp)},
	}
}

func marshalJSONObject(o jsonObject) json.RawMessage {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, field := range o {
		if i > 0 {
			buf.WriteByte(',')
		}
		key, _ := json.Marshal(field.name)
		buf.Write(key)
		buf.WriteByte(':')
		buf.Write(field.value)
	}
	buf.WriteByte('}')
	return buf.Bytes()
}

func deepMergeObjects(base, patch jsonObject) jsonObject {
	out := slices.Clone(base)
	for _, pf := range patch {
		idx := slices.IndexFunc(out, func(f jsonField) bool { return f.name == pf.name })
		if idx < 0 {
			out = append(out, pf)
			continue
		}
		pVal := bytes.TrimSpace(pf.value)
		bVal := bytes.TrimSpace(out[idx].value)
		if len(pVal) > 0 && pVal[0] == '{' && len(bVal) > 0 && bVal[0] == '{' {
			var bObj, pObj jsonObject
			if err := json.Unmarshal(bVal, &bObj); err == nil {
				if err := json.Unmarshal(pVal, &pObj); err == nil && len(pObj) > 0 {
					out[idx].value = marshalJSONObject(deepMergeObjects(bObj, pObj))
					continue
				}
			}
		}
		out[idx].value = pf.value
	}
	return out
}

func unsetObjectPaths(obj jsonObject, paths []string) jsonObject {
	out := slices.Clone(obj)
	for _, path := range paths {
		segments := strings.Split(path, ".")
		out = unsetSegments(out, segments)
	}
	return out
}

func unsetSegments(obj jsonObject, segments []string) jsonObject {
	if len(segments) == 0 {
		return obj
	}
	idx := slices.IndexFunc(obj, func(f jsonField) bool { return f.name == segments[0] })
	if idx < 0 {
		return obj
	}
	if len(segments) == 1 {
		return slices.Delete(obj, idx, idx+1)
	}
	var child jsonObject
	if err := json.Unmarshal(obj[idx].value, &child); err == nil {
		obj[idx].value = marshalJSONObject(unsetSegments(child, segments[1:]))
	}
	return obj
}

func resolveCaseJSON(t *testing.T, c casePayload) []byte {
	t.Helper()
	var root jsonObject
	if c.Base == "defaults" {
		root = defaultPHPConfigObject()
	}
	if len(bytes.TrimSpace(c.Config)) > 0 {
		var patch jsonObject
		if err := json.Unmarshal(c.Config, &patch); err != nil {
			t.Fatalf("case %s: unmarshal patch: %v", c.ID, err)
		}
		root = deepMergeObjects(root, patch)
	}
	if len(c.Unset) > 0 {
		root = unsetObjectPaths(root, c.Unset)
	}
	return marshalJSONObject(root)
}

func wrapSectionJSON(t *testing.T, section string, raw json.RawMessage, forceEnable bool) []byte {
	t.Helper()
	var obj jsonObject
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("unmarshal section %s: %v", section, err)
		}
	}
	if forceEnable {
		if idx := slices.IndexFunc(obj, func(f jsonField) bool { return f.name == "enable" }); idx >= 0 {
			obj[idx].value = json.RawMessage("true")
		} else {
			obj = append(jsonObject{{name: "enable", value: json.RawMessage("true")}}, obj...)
		}
	}
	return marshalJSONObject(jsonObject{{name: section, value: marshalJSONObject(obj)}})
}

func headersToEntries(headers []Header) [][2]string {
	entries := make([][2]string, len(headers))
	for i, h := range headers {
		entries[i] = [2]string{h.Name, h.Value}
	}
	return entries
}

func TestConformanceHeaders(t *testing.T) {
	cases, fixtures := loadFixtureGroup(t, "headers")
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			rawOut := fixtures[tc.ID]
			switch tc.Fn {
			case "headers":
				var want headersFixtureOut
				if err := json.Unmarshal(rawOut, &want); err != nil {
					t.Fatalf("unmarshal expected: %v", err)
				}
				cfgJSON := resolveCaseJSON(t, tc)
				policy, err := FromJSON(cfgJSON)
				if err != nil {
					t.Fatalf("FromJSON failed: %v", err)
				}
				got := headersToEntries(policy.Headers())
				if tc.ID == "headers-x-xss-protection-zero-php-filter" {
					// Deliberate divergence: PHP array_filter drops "0" as falsy; Go emits X-XSS-Protection: 0.
					if policy.HeaderMap()["X-XSS-Protection"] != "0" {
						t.Fatalf("expected X-XSS-Protection: 0, got %v", policy.HeaderMap())
					}
					withoutXSS := slices.DeleteFunc(slices.Clone(got), func(e [2]string) bool {
						return e[0] == "X-XSS-Protection"
					})
					if !reflect.DeepEqual(withoutXSS, want.Entries) {
						t.Fatalf("entries (excluding X-XSS-Protection) =\n%#v\nwant:\n%#v", withoutXSS, want.Entries)
					}
					return
				}
				if !reflect.DeepEqual(got, want.Entries) {
					t.Fatalf("entries =\n%#v\nwant:\n%#v", got, want.Entries)
				}
			case "from_file_defaults":
				var want headersFixtureOut
				if err := json.Unmarshal(rawOut, &want); err != nil {
					t.Fatalf("unmarshal expected: %v", err)
				}
				path := filepath.Join(t.TempDir(), "secure-headers.json")
				if err := os.WriteFile(path, marshalJSONObject(defaultPHPConfigObject()), 0o600); err != nil {
					t.Fatal(err)
				}
				policy, err := FromFile(path)
				if err != nil {
					t.Fatalf("FromFile failed: %v", err)
				}
				if got := headersToEntries(policy.Headers()); !reflect.DeepEqual(got, want.Entries) {
					t.Fatalf("entries =\n%#v\nwant:\n%#v", got, want.Entries)
				}
			case "from_file_missing":
				var want fromFileMissingOut
				if err := json.Unmarshal(rawOut, &want); err != nil {
					t.Fatalf("unmarshal expected: %v", err)
				}
				if !want.Throws {
					t.Fatalf("expected fixture throws=true")
				}
				_, err := FromFile(filepath.Join(t.TempDir(), "does-not-exist.json"))
				if !errors.Is(err, ErrInvalidConfig) || !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("FromFile missing error = %v, want ErrInvalidConfig wrapping os.ErrNotExist", err)
				}
			default:
				t.Fatalf("unexpected fn %q", tc.Fn)
			}
		})
	}
}

func TestConformanceCSP(t *testing.T) {
	cases, fixtures := loadFixtureGroup(t, "csp")
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			var want string
			if err := json.Unmarshal(fixtures[tc.ID], &want); err != nil {
				t.Fatalf("unmarshal expected: %v", err)
			}
			policy, err := FromJSON(wrapSectionJSON(t, "csp", tc.Config, true))
			switch tc.ID {
			case "csp-hashes-valid-and-invalid":
				// Deliberate security divergence: reject unsupported algorithms and malformed base64 hashes instead of silently dropping them.
				if !errors.Is(err, ErrInvalidHash) {
					t.Fatalf("err = %v, want ErrInvalidHash", err)
				}
				validJSON := []byte(`{"csp":{"enable":true,"script-src":{"self":true,"hashes":{"sha256":["eAhF1Kdccp0BTXM6nMW7SYBdV0c3fZwzcC177TQ692g="],"sha384":["  oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC  "],"sha512":["z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg=="]}}}}`)
				validPolicy, err := FromJSON(validJSON)
				if err != nil {
					t.Fatalf("valid hashes FromJSON failed: %v", err)
				}
				if got := validPolicy.HeaderMap()["Content-Security-Policy"]; got != want {
					t.Fatalf("valid hashes CSP =\n%q\nwant:\n%q", got, want)
				}
				return
			case "csp-nonces-valid-and-invalid":
				// Deliberate security divergence: reject malformed configured base64 nonces instead of silently dropping them.
				if !errors.Is(err, ErrInvalidNonce) {
					t.Fatalf("err = %v, want ErrInvalidNonce", err)
				}
				validJSON := []byte(`{"csp":{"enable":true,"script-src":{"nonces":["Mzk3Nzg4MTcwMiw2MjQ3MTQ3OTk=","  oYvCFuvmnmawgMYMpObFBw  ","JTDEJ1tJpkGVoRUcTBE9s6EbWk0sVDYtLrZ909/1KRzJcxGE"]}}}`)
				validPolicy, err := FromJSON(validJSON)
				if err != nil {
					t.Fatalf("valid nonces FromJSON failed: %v", err)
				}
				if got := validPolicy.HeaderMap()["Content-Security-Policy"]; got != want {
					t.Fatalf("valid nonces CSP =\n%q\nwant:\n%q", got, want)
				}
				return
			}
			if err != nil {
				t.Fatalf("FromJSON failed: %v", err)
			}
			got := policy.HeaderMap()["Content-Security-Policy"]
			if got != want {
				t.Fatalf("CSP =\n%q\nwant:\n%q", got, want)
			}
		})
	}
}

func TestConformanceHSTS(t *testing.T) {
	cases, fixtures := loadFixtureGroup(t, "hsts")
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			var want string
			if err := json.Unmarshal(fixtures[tc.ID], &want); err != nil {
				t.Fatalf("unmarshal expected: %v", err)
			}
			policy, err := FromJSON(wrapSectionJSON(t, "hsts", tc.Config, true))
			if tc.ID == "hsts-preload-only" {
				// Deliberate security divergence: reject preload without includeSubDomains and max-age >= 31536000.
				if want != "max-age=1440; preload" {
					t.Fatalf("unexpected PHP fixture output: %q", want)
				}
				if !errors.Is(err, ErrInvalidHSTSPreload) {
					t.Fatalf("err = %v, want ErrInvalidHSTSPreload", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("FromJSON failed: %v", err)
			}
			got := policy.HeaderMap()["Strict-Transport-Security"]
			if got != want {
				t.Fatalf("HSTS = %q, want %q", got, want)
			}
		})
	}
}

func TestConformancePermissionsPolicy(t *testing.T) {
	cases, fixtures := loadFixtureGroup(t, "permissions-policy")
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			var want string
			if err := json.Unmarshal(fixtures[tc.ID], &want); err != nil {
				t.Fatalf("unmarshal expected: %v", err)
			}
			policy, err := FromJSON(wrapSectionJSON(t, "permissions-policy", tc.Config, true))
			if err != nil {
				t.Fatalf("FromJSON failed: %v", err)
			}
			got := policy.HeaderMap()["Permissions-Policy"]
			if got != want {
				t.Fatalf("Permissions-Policy = %q, want %q", got, want)
			}
		})
	}
}

func TestConformanceClearSiteData(t *testing.T) {
	cases, fixtures := loadFixtureGroup(t, "clear-site-data")
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			var want string
			if err := json.Unmarshal(fixtures[tc.ID], &want); err != nil {
				t.Fatalf("unmarshal expected: %v", err)
			}
			policy, err := FromJSON(wrapSectionJSON(t, "clear-site-data", tc.Config, true))
			if err != nil {
				t.Fatalf("FromJSON failed: %v", err)
			}
			got := policy.HeaderMap()["Clear-Site-Data"]
			if got != want {
				t.Fatalf("Clear-Site-Data = %q, want %q", got, want)
			}
		})
	}
}

func TestConformanceExpectCT(t *testing.T) {
	cases, fixtures := loadFixtureGroup(t, "expect-ct")
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			var want string
			if err := json.Unmarshal(fixtures[tc.ID], &want); err != nil {
				t.Fatalf("unmarshal expected: %v", err)
			}
			policy, err := FromJSON(wrapSectionJSON(t, "expect-ct", tc.Config, true))
			if err != nil {
				t.Fatalf("FromJSON failed: %v", err)
			}
			got := policy.HeaderMap()["Expect-CT"]
			if got != want {
				t.Fatalf("Expect-CT = %q, want %q", got, want)
			}
		})
	}
}

func TestConformanceNonceLifecycle(t *testing.T) {
	cases, fixtures := loadFixtureGroup(t, "nonce-lifecycle")
	policy, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	headerMap := func(t *testing.T, store *NonceStore) map[string]string {
		t.Helper()
		headers, err := policy.HeadersWithNonces(store)
		if err != nil {
			t.Fatal(err)
		}
		m := make(map[string]string, len(headers))
		for _, h := range headers {
			m[h.Name] = h.Value
		}
		return m
	}

	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			var want map[string]any
			if err := json.Unmarshal(fixtures[tc.ID], &want); err != nil {
				t.Fatalf("unmarshal expected: %v", err)
			}
			var got map[string]any
			switch tc.Scenario {
			case "script-single":
				store := NewNonceStore()
				n, err := store.Nonce()
				if err != nil {
					t.Fatal(err)
				}
				h := headerMap(t, store)
				csp, hasCSP := h["Content-Security-Policy"]
				got = map[string]any{
					"nonce_len":               float64(len(n)),
					"nonce_valid_base64":      validBase64(n),
					"has_csp":                 hasCSP,
					"matches_expected_format": csp == "script-src 'nonce-"+n+"'",
				}
			case "style-helper":
				store := NewNonceStore()
				n, err := store.Nonce(NonceTargetStyle)
				if err != nil {
					t.Fatal(err)
				}
				h := headerMap(t, store)
				csp, hasCSP := h["Content-Security-Policy"]
				got = map[string]any{
					"nonce_len":               float64(len(n)),
					"nonce_valid_base64":      validBase64(n),
					"has_csp":                 hasCSP,
					"matches_expected_format": csp == "style-src 'nonce-"+n+"'",
				}
			case "both-script-and-style":
				store := NewNonceStore()
				script, err := store.Nonce(NonceTargetScript)
				if err != nil {
					t.Fatal(err)
				}
				style, err := store.Nonce(NonceTargetStyle)
				if err != nil {
					t.Fatal(err)
				}
				h := headerMap(t, store)
				got = map[string]any{
					"distinct":                script != style,
					"matches_expected_format": h["Content-Security-Policy"] == "script-src 'nonce-"+script+"'; style-src 'nonce-"+style+"'",
				}
			case "remove-all":
				store := NewNonceStore()
				_, _ = store.Nonce(NonceTargetScript)
				_, _ = store.Nonce(NonceTargetStyle)
				store.ClearNonces()
				h := headerMap(t, store)
				_, hasCSP := h["Content-Security-Policy"]
				got = map[string]any{"has_csp": hasCSP}
			case "remove-target":
				store := NewNonceStore()
				script, _ := store.Nonce(NonceTargetScript)
				_, _ = store.Nonce(NonceTargetStyle)
				if err := store.RemoveNonce(NonceTargetStyle, ""); err != nil {
					t.Fatal(err)
				}
				h := headerMap(t, store)
				got = map[string]any{
					"matches_expected_format": h["Content-Security-Policy"] == "script-src 'nonce-"+script+"'",
				}
			case "remove-specific":
				store := NewNonceStore()
				n1, _ := store.Nonce(NonceTargetScript)
				n2, _ := store.Nonce(NonceTargetScript)
				if err := store.RemoveNonce(NonceTargetScript, n1); err != nil {
					t.Fatal(err)
				}
				h := headerMap(t, store)
				got = map[string]any{
					"matches_expected_format": h["Content-Security-Policy"] == "script-src 'nonce-"+n2+"'",
				}
			case "cleared-on-destruct":
				// Each request uses its own isolated NonceStore, preventing cross-request leakage.
				req1 := NewNonceStore()
				n1, _ := req1.Nonce(NonceTargetScript)
				h1 := headerMap(t, req1)
				req2 := NewNonceStore()
				h2 := headerMap(t, req2)
				_, hasCSP2 := h2["Content-Security-Policy"]
				got = map[string]any{
					"first_matches":    h1["Content-Security-Policy"] == "script-src 'nonce-"+n1+"'",
					"second_omits_csp": !hasCSP2,
				}
			default:
				t.Fatalf("unexpected scenario %q", tc.Scenario)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("scenario %s = %#v, want %#v", tc.Scenario, got, want)
			}
		})
	}
}
