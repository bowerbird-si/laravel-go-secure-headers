// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"unicode/utf8"
)

const maxConfigBytes = 1 << 20
const maxConfigDepth = 32

// ParseConfigJSON decodes a PHP config/secure-headers.php associative array represented as JSON.
// It preserves the order of policy entries and treats empty PHP arrays as empty objects when
// appropriate. The document supplies the policy values. For the shipped policy use DefaultConfig.
func ParseConfigJSON(data []byte) (Config, error) {
	if len(data) > maxConfigBytes {
		return Config{}, &Error{Kind: ErrInvalidJSON, Message: "configuration exceeds 1 MiB"}
	}
	if !utf8.Valid(data) {
		return Config{}, &Error{Kind: ErrInvalidJSON, Message: "configuration must be UTF-8"}
	}
	if err := checkJSON(data); err != nil {
		return Config{}, err
	}
	if data = bytes.TrimSpace(data); data[0] == 'n' {
		return Config{}, &Error{Kind: ErrInvalidJSON, Message: "configuration must be an object"}
	}
	cfg := Config{
		RemoveServerHeader: true,
		RemoveXPoweredBy:   true,
		HSTS:               HSTSConfig{MaxAge: defaultHSTSMaxAge},
		ExpectCT:           ExpectCTConfig{MaxAge: defaultExpectCTMaxAge},
		NEL:                NELConfig{MaxAge: 86400, FailureFraction: 1},
	}
	var root, clear, reporting, permissions, csp, hsts, nel, expectCT jsonObject
	if err := decodeJSON(data, "config", &root); err != nil {
		return Config{}, err
	}
	if err := root.decode("config", map[string]any{
		"server": &cfg.Server, "x-content-type-options": &cfg.XContentTypeOptions,
		"x-dns-prefetch-control": &cfg.XDNSPrefetchControl, "x-download-options": &cfg.XDownloadOptions,
		"x-frame-options": &cfg.XFrameOptions, "x-permitted-cross-domain-policies": &cfg.XPermittedCrossDomainPolicies,
		"x-powered-by": &cfg.XPoweredBy, "x-xss-protection": &cfg.XXSSProtection,
		"referrer-policy": &cfg.ReferrerPolicy, "cross-origin-embedder-policy": &cfg.CrossOriginEmbedderPolicy,
		"cross-origin-opener-policy": &cfg.CrossOriginOpenerPolicy, "cross-origin-resource-policy": &cfg.CrossOriginResourcePolicy,
		"remove-server-header": &cfg.RemoveServerHeader, "remove-x-powered-by": &cfg.RemoveXPoweredBy,
		"overwrite-existing": &cfg.OverwriteExisting, "clear-site-data": &clear,
		"reporting": &reporting, "permissions-policy": &permissions, "csp": &csp,
		"hsts": &hsts, "nel": &nel, "expect-ct": &expectCT,
	}); err != nil {
		return Config{}, err
	}
	if xpb := bytes.TrimSpace(root.get("x-powered-by")); len(xpb) == 0 || bytes.Equal(xpb, []byte("null")) {
		if err := decodeJSON(root.get("x-power-by"), "x-power-by", &cfg.XPoweredBy); err != nil {
			return Config{}, err
		}
	}
	if err := hsts.decode("hsts", map[string]any{
		"enable": &cfg.HSTS.Enable, "max-age": &cfg.HSTS.MaxAge,
		"include-sub-domains": &cfg.HSTS.IncludeSubDomains, "preload": &cfg.HSTS.Preload,
	}); err != nil {
		return Config{}, err
	}
	if err := nel.decode("nel", map[string]any{
		"enable": &cfg.NEL.Enable, "report-to": &cfg.NEL.ReportTo, "max-age": &cfg.NEL.MaxAge,
		"include-subdomains": &cfg.NEL.IncludeSubdomains, "success-fraction": &cfg.NEL.SuccessFraction,
		"failure-fraction": &cfg.NEL.FailureFraction,
	}); err != nil {
		return Config{}, err
	}
	if err := expectCT.decode("expect-ct", map[string]any{
		"enable": &cfg.ExpectCT.Enable, "max-age": &cfg.ExpectCT.MaxAge,
		"enforce": &cfg.ExpectCT.Enforce, "report-uri": &cfg.ExpectCT.ReportURI,
	}); err != nil {
		return Config{}, err
	}
	if err := decodeFlags(clear, "clear-site-data", clearSiteFlags(&cfg.ClearSiteData), &cfg.ClearSiteData.order); err != nil {
		return Config{}, err
	}
	if err := clear.decode("clear-site-data", map[string]any{"enable": &cfg.ClearSiteData.Enable, "all": &cfg.ClearSiteData.All}); err != nil {
		return Config{}, err
	}
	for _, field := range reporting {
		endpoint := ReportingEndpoint{Name: field.name}
		if err := decodeJSON(field.value, "reporting.url", &endpoint.URL); err != nil {
			return Config{}, err
		}
		cfg.Reporting = append(cfg.Reporting, endpoint)
	}
	if err := decodePermissions(permissions, &cfg.PermissionsPolicy); err != nil {
		return Config{}, err
	}
	if err := decodeCSP(csp, &cfg.CSP); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func checkJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	depth := 0
	started := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) && started && depth == 0 {
			return nil
		}
		if err != nil {
			return &Error{Kind: ErrInvalidJSON, Cause: err}
		}
		if started && depth == 0 {
			return &Error{Kind: ErrInvalidJSON, Message: "unexpected trailing data"}
		}
		started = true
		switch token := token.(type) {
		case json.Delim:
			if token == '{' || token == '[' {
				depth++
				if depth > maxConfigDepth {
					return &Error{Kind: ErrInvalidJSON, Message: "configuration exceeds maximum nesting depth"}
				}
			} else {
				depth--
			}
		case string:
			if err := validateHeaderValue("config", token); err != nil {
				return err
			}
		}
	}
}

type jsonField struct {
	name  string
	value json.RawMessage
}

type jsonObject []jsonField

// UnmarshalJSON keeps PHP's insertion order, including for repeated keys.
func (o *jsonObject) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if bytes.Equal(data, []byte("null")) {
		*o = nil
		return nil
	}
	if data[0] == '[' {
		var values []json.RawMessage
		if err := json.Unmarshal(data, &values); err != nil {
			return err
		}
		if len(values) != 0 {
			return errors.New("expected an object or an empty PHP array")
		}
		*o = nil
		return nil
	}
	if data[0] != '{' {
		return errors.New("expected an object")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if _, err := decoder.Token(); err != nil {
		return err
	}
	positions := make(map[string]int)
	var fields jsonObject
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return err
		}
		name := key.(string)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		if i, ok := positions[name]; ok {
			fields[i].value = value
		} else {
			positions[name] = len(fields)
			fields = append(fields, jsonField{name, value})
		}
	}
	*o = fields
	return nil
}

func (o jsonObject) get(name string) json.RawMessage {
	for _, field := range o {
		if field.name == name {
			return field.value
		}
	}
	return nil
}

func decodeJSON(data json.RawMessage, field string, dst any) error {
	if len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return &Error{Kind: ErrInvalidJSON, Field: field, Cause: err}
	}
	return nil
}

func (o jsonObject) decode(path string, bindings map[string]any) error {
	for _, field := range o {
		if dst, ok := bindings[field.name]; ok {
			if err := decodeJSON(field.value, path+"."+field.name, dst); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o jsonObject) strings(path, key string) ([]string, error) {
	return decodeStringSlice(o.get(key), path+"."+key)
}

func decodeStringSlice(data json.RawMessage, field string) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if bytes.TrimSpace(data)[0] == '{' {
		var entries jsonObject
		if err := decodeJSON(data, field, &entries); err != nil {
			return nil, err
		}
		values := make([]string, len(entries))
		for i, entry := range entries {
			if err := decodeJSON(entry.value, field, &values[i]); err != nil {
				return nil, err
			}
		}
		return values, nil
	}
	var values []string
	err := decodeJSON(data, field, &values)
	return values, err
}

func decodeFlags(o jsonObject, path string, flags []namedFlag, order *[]string) error {
	for _, field := range o {
		i := slices.IndexFunc(flags, func(flag namedFlag) bool { return flag.name == field.name })
		if i < 0 {
			continue
		}
		if err := decodeJSON(field.value, path+"."+field.name, flags[i].enabled); err != nil {
			return err
		}
		*order = append(*order, field.name)
	}
	return nil
}

func decodePermissions(o jsonObject, cfg *PermissionsPolicyConfig) error {
	for _, field := range o {
		if field.name == "enable" {
			if err := decodeJSON(field.value, "permissions-policy.enable", &cfg.Enable); err != nil {
				return err
			}
			continue
		}
		var options jsonObject
		path := "permissions-policy." + field.name
		if err := decodeJSON(field.value, path, &options); err != nil {
			return err
		}
		directive := PermissionsDirective{Name: field.name}
		if err := options.decode(path, map[string]any{"none": &directive.None, "*": &directive.Wildcard, "self": &directive.Self}); err != nil {
			return err
		}
		origins, err := options.strings(path, "origins")
		if err != nil {
			return err
		}
		directive.Origins = origins
		cfg.Directives = append(cfg.Directives, directive)
	}
	return nil
}

func decodeCSP(o jsonObject, cfg *CSPConfig) error {
	const path = "csp"
	var sandbox, trustedTypes, requireTrustedTypesFor jsonObject
	if err := o.decode(path, map[string]any{
		"enable": &cfg.Enable, "report-only": &cfg.ReportOnly,
		"report-to": &cfg.ReportTo, "block-all-mixed-content": &cfg.BlockAllMixedContent,
		"upgrade-insecure-requests": &cfg.UpgradeInsecureRequests, "sandbox": &sandbox,
		"require-trusted-types-for": &requireTrustedTypesFor, "trusted-types": &trustedTypes,
	}); err != nil {
		return err
	}
	if err := sandbox.decode("csp.sandbox", map[string]any{"enable": &cfg.Sandbox.Enable}); err != nil {
		return err
	}
	if err := decodeFlags(sandbox, "csp.sandbox", sandboxFlags(&cfg.Sandbox), &cfg.Sandbox.order); err != nil {
		return err
	}
	if err := requireTrustedTypesFor.decode("csp.require-trusted-types-for", map[string]any{"script": &cfg.RequireTrustedTypesFor.Script}); err != nil {
		return err
	}
	if err := trustedTypes.decode("csp.trusted-types", map[string]any{
		"enable": &cfg.TrustedTypes.Enable, "none": &cfg.TrustedTypes.None,
		"allow-duplicates": &cfg.TrustedTypes.AllowDuplicates,
	}); err != nil {
		return err
	}
	var err error
	cfg.TrustedTypes.Policies, err = trustedTypes.strings("csp.trusted-types", "policies")
	if err != nil {
		return err
	}
	cfg.ReportURI, err = o.strings(path, "report-uri")
	if err != nil {
		return err
	}
	for _, field := range o {
		if !cspDirectiveAllowed(field.name) {
			continue
		}
		directive, err := decodeCSPDirective(field)
		if err != nil {
			return err
		}
		cfg.Directives = append(cfg.Directives, directive)
	}
	return nil
}

func decodeCSPDirective(field jsonField) (CSPDirective, error) {
	path := "csp." + field.name
	var options, hashes jsonObject
	d := CSPDirective{Name: field.name}
	if err := decodeJSON(field.value, path, &options); err != nil {
		return d, err
	}
	if err := options.decode(path, map[string]any{"none": &d.None, "hashes": &hashes}); err != nil {
		return d, err
	}
	if err := decodeFlags(options, path, keywordFlags(&d), &d.keywordOrder); err != nil {
		return d, err
	}
	for _, list := range []struct {
		name string
		dst  *[]string
	}{
		{"schemes", &d.Schemes},
		{"allow", &d.Allow},
		{"nonces", &d.Nonces},
	} {
		values, err := options.strings(path, list.name)
		if err != nil {
			return d, err
		}
		*list.dst = values
	}
	for _, hash := range hashes {
		if err := validateHeaderValue("csp.hashes.algorithm", hash.name); err != nil {
			return d, err
		}
		if !supportedHash(hash.name) {
			return d, &Error{Kind: ErrInvalidHash, Field: "csp.hashes.algorithm", Message: "unsupported hash algorithm"}
		}
		values, err := decodeStringSlice(hash.value, path+".hashes."+hash.name)
		if err != nil {
			return d, err
		}
		d.Hashes = append(d.Hashes, CSPHashGroup{Algorithm: hash.name, Values: values})
	}
	return d, nil
}
