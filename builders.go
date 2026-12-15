// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

type namedFlag struct {
	name    string
	enabled *bool
}

func enabledFlags(flags []namedFlag, order []string) []string {
	var enabled []string
	for _, name := range order {
		for _, flag := range flags {
			if flag.name == name && *flag.enabled {
				enabled = append(enabled, name)
				break
			}
		}
	}
	for _, flag := range flags {
		if *flag.enabled && !slices.Contains(enabled, flag.name) {
			enabled = append(enabled, flag.name)
		}
	}
	return enabled
}

func clearSiteFlags(c *ClearSiteDataConfig) []namedFlag {
	return []namedFlag{
		{"cache", &c.Cache},
		{"clientHints", &c.ClientHints},
		{"cookies", &c.Cookies},
		{"storage", &c.Storage},
		{"executionContexts", &c.ExecutionContexts},
	}
}

func sandboxFlags(c *SandboxConfig) []namedFlag {
	return []namedFlag{
		{"allow-downloads", &c.AllowDownloads},
		{"allow-forms", &c.AllowForms},
		{"allow-modals", &c.AllowModals},
		{"allow-orientation-lock", &c.AllowOrientationLock},
		{"allow-pointer-lock", &c.AllowPointerLock},
		{"allow-popups", &c.AllowPopups},
		{"allow-popups-to-escape-sandbox", &c.AllowPopupsToEscapeSandbox},
		{"allow-presentation", &c.AllowPresentation},
		{"allow-same-origin", &c.AllowSameOrigin},
		{"allow-scripts", &c.AllowScripts},
		{"allow-storage-access-by-user-activation", &c.AllowStorageAccessByUserActivation},
		{"allow-top-navigation", &c.AllowTopNavigation},
		{"allow-top-navigation-by-user-activation", &c.AllowTopNavigationByUserActivation},
		{"allow-top-navigation-to-custom-protocols", &c.AllowTopNavigationToCustomProtocols},
	}
}

func keywordFlags(d *CSPDirective) []namedFlag {
	return []namedFlag{
		{"self", &d.Self},
		{"unsafe-inline", &d.UnsafeInline},
		{"unsafe-eval", &d.UnsafeEval},
		{"wasm-unsafe-eval", &d.WasmUnsafeEval},
		{"unsafe-hashes", &d.UnsafeHashes},
		{"strict-dynamic", &d.StrictDynamic},
		{"report-sample", &d.ReportSample},
		{"unsafe-allow-redirects", &d.UnsafeAllowRedirects},
	}
}

func buildReporting(endpoints []ReportingEndpoint) string {
	values := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		values = append(values, endpoint.Name+`="`+endpoint.URL+`"`)
	}
	return strings.Join(values, ", ")
}

func (c ClearSiteDataConfig) header() string {
	if !c.Enable {
		return ""
	}
	if c.All {
		return `"*"`
	}
	flags := enabledFlags(clearSiteFlags(&c), c.order)
	for i, flag := range flags {
		flags[i] = `"` + flag + `"`
	}
	return strings.Join(flags, ", ")
}

func (c HSTSConfig) header() string {
	if !c.Enable {
		return ""
	}
	value := "max-age=" + strconv.FormatInt(max(c.MaxAge, 0), 10)
	if c.IncludeSubDomains {
		value += "; includeSubDomains"
	}
	if c.Preload {
		value += "; preload"
	}
	return value
}

func (c ExpectCTConfig) header() string {
	if !c.Enable {
		return ""
	}
	value := "max-age=" + strconv.FormatInt(max(c.MaxAge, 0), 10)
	if c.Enforce {
		value += ", enforce"
	}
	if validURL(c.ReportURI) {
		value += `, report-uri="` + c.ReportURI + `"`
	}
	return value
}

func (c NELConfig) header() string {
	if !c.Enable || c.ReportTo == "" {
		return ""
	}
	return fmt.Sprintf(`{"report_to":%s,"max_age":%d,"include_subdomains":%t,"success_fraction":%s,"failure_fraction":%s}`,
		phpJSONString(c.ReportTo), c.MaxAge, c.IncludeSubdomains, phpJSONFloat(c.SuccessFraction), phpJSONFloat(c.FailureFraction))
}

// phpJSONString quotes a validated NEL endpoint name using PHP's default JSON escapes.
func phpJSONString(value string) string {
	var result strings.Builder
	result.WriteByte('"')
	for _, r := range value {
		switch {
		case r == '"' || r == '\\' || r == '/':
			result.WriteByte('\\')
			result.WriteRune(r)
		case r < 0x7f:
			result.WriteRune(r)
		case r <= 0xffff:
			fmt.Fprintf(&result, `\u%04x`, r)
		default:
			first, second := utf16.EncodeRune(r)
			fmt.Fprintf(&result, `\u%04x\u%04x`, first, second)
		}
	}
	result.WriteByte('"')
	return result.String()
}

func phpJSONFloat(value float64) string {
	significand, exponent, scientific := strings.Cut(strconv.FormatFloat(value, 'g', -1, 64), "e")
	if !strings.ContainsRune(significand, '.') {
		significand += ".0"
	}
	if scientific {
		power, _ := strconv.Atoi(exponent)
		return significand + "e" + strconv.Itoa(power)
	}
	return significand
}

func (c PermissionsPolicyConfig) header() string {
	if !c.Enable {
		return ""
	}
	values := make([]string, 0, len(c.Directives))
	for _, directive := range c.Directives {
		values = append(values, directive.Name+"="+directive.value())
	}
	return strings.Join(values, ", ")
}

func (d PermissionsDirective) value() string {
	if d.None {
		return "()"
	}
	if d.Wildcard {
		return "*"
	}
	var origins []string
	if d.Self {
		origins = append(origins, "self")
	}
	for _, origin := range d.Origins {
		origin = strings.Trim(origin, " ")
		if !strings.ContainsAny(origin, "()") && validURL(origin) {
			origins = append(origins, `"`+origin+`"`)
		}
	}
	return "(" + strings.Join(origins, " ") + ")"
}

func (c CSPConfig) header(nonces nonceSnapshot) Header {
	name := "Content-Security-Policy"
	if c.ReportOnly {
		name += "-Report-Only"
	}
	if !c.Enable {
		return Header{Name: name}
	}

	var parts []string
	for _, directive := range c.Directives {
		if !cspDirectiveAllowed(directive.Name) {
			continue
		}
		if value := directive.value(nonces.take(directive.Name)); value != "" {
			parts = append(parts, directive.Name+" "+value)
		}
	}
	if len(nonces.script) != 0 {
		parts = append(parts, "script-src "+CSPDirective{}.value(nonces.script))
	}
	if len(nonces.style) != 0 {
		parts = append(parts, "style-src "+CSPDirective{}.value(nonces.style))
	}
	if c.Sandbox.Enable {
		parts = append(parts, strings.Join(append([]string{"sandbox"}, enabledFlags(sandboxFlags(&c.Sandbox), c.Sandbox.order)...), " "))
	}
	if c.RequireTrustedTypesFor.Script {
		parts = append(parts, "require-trusted-types-for 'script'")
	}
	if c.TrustedTypes.Enable {
		parts = append(parts, c.TrustedTypes.value())
	}
	if c.BlockAllMixedContent {
		parts = append(parts, "block-all-mixed-content")
	}
	if c.UpgradeInsecureRequests {
		parts = append(parts, "upgrade-insecure-requests")
	}
	if c.ReportTo != "" {
		parts = append(parts, "report-to "+c.ReportTo)
	}
	if uris := appendNonempty(nil, c.ReportURI); len(uris) != 0 {
		parts = append(parts, "report-uri "+strings.Join(uris, " "))
	}
	return Header{Name: name, Value: strings.Join(parts, "; ")}
}

func (d CSPDirective) value(nonces []string) string {
	if d.None {
		return "'none'"
	}
	sources := enabledFlags(keywordFlags(&d), d.keywordOrder)
	for i, keyword := range sources {
		sources[i] = "'" + keyword + "'"
	}
	for _, scheme := range d.Schemes {
		scheme = strings.Trim(scheme, " ")
		sources = append(sources, strings.TrimSuffix(scheme, ":")+":")
	}
	for _, group := range d.Hashes {
		if supportedHash(group.Algorithm) {
			sources = appendBase64Sources(sources, group.Algorithm, group.Values)
		}
	}
	sources = appendBase64Sources(sources, "nonce", d.Nonces)
	sources = appendBase64Sources(sources, "nonce", nonces)
	return strings.Join(appendNonempty(sources, d.Allow), " ")
}

func (c TrustedTypesConfig) value() string {
	if c.None {
		return "trusted-types 'none'"
	}
	sources := []string{"trusted-types"}
	for _, policy := range c.Policies {
		if trimmed := strings.Trim(policy, " "); trimmed != "" {
			sources = append(sources, trimmed)
		}
	}
	if c.AllowDuplicates {
		sources = append(sources, "'allow-duplicates'")
	}
	return strings.Join(sources, " ")
}

func appendNonempty(dst, values []string) []string {
	for _, value := range values {
		if value != "" {
			dst = append(dst, value)
		}
	}
	return dst
}

func appendBase64Sources(dst []string, name string, values []string) []string {
	for _, value := range values {
		trimmed := strings.Trim(value, " ")
		if validBase64(trimmed) {
			dst = append(dst, "'"+name+"-"+trimmed+"'")
		}
	}
	return dst
}

func supportedHash(algorithm string) bool {
	return algorithm == "sha256" || algorithm == "sha384" || algorithm == "sha512"
}
