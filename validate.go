package secureheaders

import (
	"encoding/base64"
	"math"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Validate checks policy settings before any headers can be emitted.
func (c Config) Validate() error {
	for _, header := range c.miscellaneous() {
		if err := validateHeaderValue(header.Name, header.Value); err != nil {
			return err
		}
	}
	if err := c.CSP.validate(); err != nil {
		return err
	}
	seenPermissions := make(map[string]struct{}, len(c.PermissionsPolicy.Directives))
	for _, directive := range c.PermissionsPolicy.Directives {
		if err := validateKey("permissions-policy", directive.Name); err != nil {
			return err
		}
		if _, dup := seenPermissions[directive.Name]; dup {
			return &Error{Kind: ErrInvalidConfig, Field: "permissions-policy", Message: "duplicate directive " + directive.Name}
		}
		seenPermissions[directive.Name] = struct{}{}
		if err := validateValues("permissions-policy.origins", directive.Origins); err != nil {
			return err
		}
	}
	for _, endpoint := range c.Reporting {
		if err := validateKey("reporting.name", endpoint.Name); err != nil {
			return err
		}
		if err := validateHeaderValue("reporting.url", endpoint.URL); err != nil {
			return err
		}
		if !validURL(endpoint.URL) {
			return &Error{Kind: ErrInvalidURL, Field: "reporting.url"}
		}
	}
	if err := validateHeaderValue("expect-ct.report-uri", c.ExpectCT.ReportURI); err != nil {
		return err
	}
	if err := c.NEL.validate(); err != nil {
		return err
	}
	if c.HSTS.Enable && c.HSTS.Preload && (!c.HSTS.IncludeSubDomains || c.HSTS.MaxAge < defaultHSTSMaxAge) {
		return &Error{Kind: ErrInvalidHSTSPreload, Field: "hsts", Message: "requires include-sub-domains and max-age of at least 31536000"}
	}
	return nil
}

func (c CSPConfig) validate() error {
	if err := validateCSPToken("csp.report-to", c.ReportTo); err != nil {
		return err
	}
	for _, value := range c.ReportURI {
		if err := validateCSPToken("csp.report-uri", value); err != nil {
			return err
		}
	}
	for _, value := range c.TrustedTypes.Policies {
		if err := validateHeaderValue("csp.trusted-types.policies", value); err != nil {
			return err
		}
		if err := validateCSPToken("csp.trusted-types.policies", strings.Trim(value, " ")); err != nil {
			return err
		}
	}
	seenDirectives := make(map[string]struct{}, len(c.Directives))
	for _, directive := range c.Directives {
		if err := directive.validate(); err != nil {
			return err
		}
		if _, dup := seenDirectives[directive.Name]; dup {
			return &Error{Kind: ErrInvalidConfig, Field: "csp.directive", Message: "duplicate directive " + directive.Name}
		}
		seenDirectives[directive.Name] = struct{}{}
	}
	return nil
}

func (d CSPDirective) validate() error {
	if err := validateCSPToken("csp.directive", d.Name); err != nil {
		return err
	}
	for _, source := range d.Allow {
		if err := validateCSPToken("csp.allow", source); err != nil {
			return err
		}
	}
	for _, scheme := range d.Schemes {
		if err := validateHeaderValue("csp.schemes", scheme); err != nil {
			return err
		}
		scheme = strings.TrimSuffix(strings.Trim(scheme, " "), ":")
		if !validScheme(scheme) {
			return &Error{Kind: ErrInvalidConfig, Field: "csp.schemes", Message: "invalid scheme"}
		}
	}
	for _, hash := range d.Hashes {
		if err := validateHeaderValue("csp.hashes.algorithm", hash.Algorithm); err != nil {
			return err
		}
		if !supportedHash(hash.Algorithm) {
			return &Error{Kind: ErrInvalidHash, Field: "csp.hashes.algorithm", Message: "unsupported hash algorithm"}
		}
		for _, value := range hash.Values {
			if err := validateHeaderValue("csp.hashes", value); err != nil {
				return err
			}
			if !validBase64(strings.Trim(value, " ")) {
				return &Error{Kind: ErrInvalidHash, Field: "csp.hashes", Message: "expected non-empty standard base64"}
			}
		}
	}
	for _, value := range d.Nonces {
		if err := validateHeaderValue("csp.nonces", value); err != nil {
			return err
		}
		if !validBase64(strings.Trim(value, " ")) {
			return &Error{Kind: ErrInvalidNonce, Field: "csp.nonces", Message: "expected non-empty standard base64"}
		}
	}
	return nil
}

func (c NELConfig) validate() error {
	if err := validateHeaderValue("nel.report-to", c.ReportTo); err != nil {
		return err
	}
	if !utf8.ValidString(c.ReportTo) || strings.ContainsFunc(c.ReportTo, unicode.IsSpace) {
		return &Error{Kind: ErrInvalidConfig, Field: "nel.report-to", Message: "must be valid UTF-8 without whitespace"}
	}
	if c.MaxAge < 0 {
		return &Error{Kind: ErrInvalidConfig, Field: "nel.max-age", Message: "must be non-negative"}
	}
	for _, fraction := range []struct {
		field string
		value float64
	}{
		{"nel.success-fraction", c.SuccessFraction},
		{"nel.failure-fraction", c.FailureFraction},
	} {
		if math.IsNaN(fraction.value) || fraction.value < 0 || fraction.value > 1 {
			return &Error{Kind: ErrInvalidConfig, Field: fraction.field, Message: "must be finite and between 0 and 1"}
		}
	}
	return nil
}

func validateValues(field string, values []string) error {
	for _, value := range values {
		if err := validateHeaderValue(field, value); err != nil {
			return err
		}
	}
	return nil
}

func validateHeaderValue(field, value string) error {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return &Error{Kind: ErrHeaderInjection, Field: field}
		}
	}
	return nil
}

func validateCSPToken(field, value string) error {
	if err := validateHeaderValue(field, value); err != nil {
		return err
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b <= ' ' || b >= 0x7f || b == ';' || b == ',' || b == '\'' || b == '"' {
			return &Error{Kind: ErrInvalidConfig, Field: field, Message: "invalid CSP token"}
		}
	}
	return nil
}

func validateKey(field, value string) error {
	if err := validateHeaderValue(field, value); err != nil {
		return err
	}
	if value == "" || (!lower(value[0]) && value[0] != '*') {
		return &Error{Kind: ErrInvalidConfig, Field: field, Message: "invalid structured field key"}
	}
	for i := 1; i < len(value); i++ {
		b := value[i]
		if !lower(b) && !digit(b) && !strings.ContainsRune("_-.*", rune(b)) {
			return &Error{Kind: ErrInvalidConfig, Field: field, Message: "invalid structured field key"}
		}
	}
	return nil
}

func lower(b byte) bool { return 'a' <= b && b <= 'z' }
func alpha(b byte) bool { return lower(b) || 'A' <= b && b <= 'Z' }
func digit(b byte) bool { return '0' <= b && b <= '9' }

func validScheme(scheme string) bool {
	if scheme == "" || !alpha(scheme[0]) {
		return false
	}
	for i := 1; i < len(scheme); i++ {
		b := scheme[i]
		if !alpha(b) && !digit(b) && b != '+' && b != '.' && b != '-' {
			return false
		}
	}
	return true
}

var base64Padded = base64.StdEncoding.Strict()
var base64Raw = base64.RawStdEncoding.Strict()

func validBase64(value string) bool {
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return false
	}
	encoding := base64Raw
	if strings.HasSuffix(value, "=") {
		encoding = base64Padded
	}
	_, err := encoding.DecodeString(value)
	return err == nil
}

// validURL checks the URL and the characters allowed in a quoted header value.
func validURL(value string) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b <= ' ' || b >= 0x7f || b == '"' || b == '\\' {
			return false
		}
	}
	u, err := url.Parse(value)
	if err != nil || !u.IsAbs() {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Host == "" {
		switch scheme {
		case "file":
			return strings.HasPrefix(u.Path, "/") && !u.OmitHost
		case "mailto", "news":
			return u.Opaque != ""
		default:
			return false
		}
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
	}
	return validHost(u.Hostname(), strings.HasPrefix(u.Host, "["))
}

func validHost(host string, bracketed bool) bool {
	if bracketed {
		address, err := netip.ParseAddr(host)
		return err == nil && address.Is6() && address.Zone() == ""
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if b := label[i]; !alpha(b) && !digit(b) && b != '-' {
				return false
			}
		}
	}
	return true
}

func cspDirectiveAllowed(name string) bool {
	return slices.Contains(cspDirectiveNames, name)
}
