// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import "slices"

// Config holds the settings from PHP's config/secure-headers.php and the Go header application options.
// Use DefaultConfig for the upstream defaults or the zero value to start with all headers disabled.
type Config struct {
	Server                        string
	XContentTypeOptions           string
	XDNSPrefetchControl           string
	XDownloadOptions              string
	XFrameOptions                 string
	XPermittedCrossDomainPolicies string
	XPoweredBy                    string
	XXSSProtection                string
	ReferrerPolicy                string
	CrossOriginEmbedderPolicy     string
	CrossOriginOpenerPolicy       string
	CrossOriginResourcePolicy     string

	// RemoveServerHeader removes any application Server header when Server is empty.
	RemoveServerHeader bool
	// RemoveXPoweredBy removes any application X-Powered-By header when XPoweredBy is empty.
	RemoveXPoweredBy bool
	// OverwriteExisting allows generated values to replace application headers.
	OverwriteExisting bool

	ClearSiteData     ClearSiteDataConfig
	HSTS              HSTSConfig
	Reporting         []ReportingEndpoint
	NEL               NELConfig
	ExpectCT          ExpectCTConfig
	PermissionsPolicy PermissionsPolicyConfig
	CSP               CSPConfig
}

// ClearSiteDataConfig configures PHP's ClearSiteDataBuilder. All takes precedence over the individual flags.
type ClearSiteDataConfig struct {
	Enable            bool
	All               bool
	Cache             bool
	ClientHints       bool
	Cookies           bool
	Storage           bool
	ExecutionContexts bool
	order             []string
}

// HSTSConfig configures PHP's StrictTransportSecurityBuilder. MaxAge is measured in seconds.
type HSTSConfig struct {
	Enable            bool
	MaxAge            int64
	IncludeSubDomains bool
	Preload           bool
}

const defaultHSTSMaxAge = 31_536_000

// ReportingEndpoint is a name and URL from PHP's reporting configuration map.
type ReportingEndpoint struct {
	Name string
	URL  string
}

// NELConfig configures PHP's SecureHeaders::networkErrorLogging. MaxAge is measured in seconds.
type NELConfig struct {
	Enable            bool
	ReportTo          string
	MaxAge            int64
	IncludeSubdomains bool
	SuccessFraction   float64
	FailureFraction   float64
}

// ExpectCTConfig configures PHP's ExpectCertificateTransparencyBuilder. MaxAge is measured in seconds.
type ExpectCTConfig struct {
	Enable    bool
	MaxAge    int64
	Enforce   bool
	ReportURI string
}

const defaultExpectCTMaxAge = 2_147_483_648

// PermissionsPolicyConfig configures PHP's PermissionsPolicyBuilder, in directive order.
type PermissionsPolicyConfig struct {
	Enable     bool
	Directives []PermissionsDirective
}

// PermissionsDirective is a feature and its allowlist in PHP's permissions-policy map.
type PermissionsDirective struct {
	Name     string
	None     bool
	Wildcard bool
	Self     bool
	Origins  []string
}

// CSPConfig configures PHP's ContentSecurityPolicyBuilder. Directives are emitted in slice order.
type CSPConfig struct {
	Enable                  bool
	ReportOnly              bool
	Directives              []CSPDirective
	Sandbox                 SandboxConfig
	RequireTrustedTypesFor  RequireTrustedTypesForConfig
	TrustedTypes            TrustedTypesConfig
	BlockAllMixedContent    bool
	UpgradeInsecureRequests bool
	ReportTo                string
	ReportURI               []string
}

// CSPDirective is a source directive for PHP's ContentSecurityPolicyBuilder::directive.
// None takes precedence over all sources, including request nonces.
type CSPDirective struct {
	Name                 string
	None                 bool
	Self                 bool
	UnsafeInline         bool
	UnsafeEval           bool
	WasmUnsafeEval       bool
	UnsafeHashes         bool
	StrictDynamic        bool
	ReportSample         bool
	UnsafeAllowRedirects bool
	Schemes              []string
	Hashes               []CSPHashGroup
	Nonces               []string
	Allow                []string
	keywordOrder         []string
}

// CSPHashGroup contains the values for one hash algorithm from PHP's hashes map.
type CSPHashGroup struct {
	Algorithm string
	Values    []string
}

// SandboxConfig configures PHP's ContentSecurityPolicyBuilder::sandbox.
type SandboxConfig struct {
	Enable                              bool
	AllowDownloads                      bool
	AllowForms                          bool
	AllowModals                         bool
	AllowOrientationLock                bool
	AllowPointerLock                    bool
	AllowPopups                         bool
	AllowPopupsToEscapeSandbox          bool
	AllowPresentation                   bool
	AllowSameOrigin                     bool
	AllowScripts                        bool
	AllowStorageAccessByUserActivation  bool
	AllowTopNavigation                  bool
	AllowTopNavigationByUserActivation  bool
	AllowTopNavigationToCustomProtocols bool
	order                               []string
}

// RequireTrustedTypesForConfig configures PHP's ContentSecurityPolicyBuilder::requireTrustedTypesFor.
type RequireTrustedTypesForConfig struct {
	Script bool
}

// TrustedTypesConfig configures PHP's ContentSecurityPolicyBuilder::trustedTypes.
type TrustedTypesConfig struct {
	Enable          bool
	None            bool
	AllowDuplicates bool
	Policies        []string
}

var cspDirectiveNames = []string{
	"base-uri", "child-src", "connect-src", "default-src", "fenced-frame-src",
	"font-src", "form-action", "frame-ancestors", "frame-src", "img-src",
	"manifest-src", "media-src", "object-src", "prefetch-src", "script-src",
	"script-src-attr", "script-src-elem", "style-src", "style-src-attr", "style-src-elem", "worker-src",
}

var permissionsDirectiveNames = []string{
	"accelerometer", "ambient-light-sensor", "attribution-reporting", "autoplay", "bluetooth",
	"browsing-topics", "camera", "compute-pressure", "cross-origin-isolated", "display-capture",
	"document-domain", "encrypted-media", "fullscreen", "gamepad", "geolocation", "gyroscope",
	"hid", "identity-credentials-get", "idle-detection", "local-fonts", "magnetometer", "microphone",
	"midi", "otp-credentials", "payment", "picture-in-picture", "publickey-credentials-create",
	"publickey-credentials-get", "screen-wake-lock", "serial", "speaker-selection", "storage-access",
	"usb", "web-share", "window-management", "xr-spatial-tracking",
}

// DefaultConfig returns an independent copy of PHP's shipped config/secure-headers.php defaults.
// It also enables removal of the Server and X-Powered-By headers in Go.
func DefaultConfig() Config {
	cfg := Config{
		XContentTypeOptions: "nosniff", XDownloadOptions: "noopen", XFrameOptions: "sameorigin",
		XPermittedCrossDomainPolicies: "none", ReferrerPolicy: "no-referrer",
		CrossOriginEmbedderPolicy: "unsafe-none", CrossOriginOpenerPolicy: "unsafe-none",
		CrossOriginResourcePolicy: "cross-origin", RemoveServerHeader: true, RemoveXPoweredBy: true,
		ClearSiteData:     ClearSiteDataConfig{Cache: true, ClientHints: true, Cookies: true, Storage: true, ExecutionContexts: true},
		HSTS:              HSTSConfig{MaxAge: defaultHSTSMaxAge},
		NEL:               NELConfig{MaxAge: 86400, FailureFraction: 1},
		ExpectCT:          ExpectCTConfig{MaxAge: defaultExpectCTMaxAge},
		PermissionsPolicy: PermissionsPolicyConfig{Enable: true},
		CSP:               CSPConfig{Enable: true},
	}
	for _, name := range permissionsDirectiveNames {
		switch name {
		case "attribution-reporting", "browsing-topics", "document-domain", "picture-in-picture", "storage-access":
			cfg.PermissionsPolicy.Directives = append(cfg.PermissionsPolicy.Directives, PermissionsDirective{Name: name, Wildcard: true})
		default:
			cfg.PermissionsPolicy.Directives = append(cfg.PermissionsPolicy.Directives, PermissionsDirective{Name: name, Self: true})
		}
	}
	for _, name := range cspDirectiveNames {
		directive := CSPDirective{Name: name}
		if name == "script-src" {
			directive.keywordOrder = []string{"self", "report-sample", "unsafe-inline", "unsafe-eval", "wasm-unsafe-eval", "unsafe-hashes", "strict-dynamic"}
			directive.Hashes = []CSPHashGroup{{Algorithm: "sha256"}, {Algorithm: "sha384"}, {Algorithm: "sha512"}}
		}
		cfg.CSP.Directives = append(cfg.CSP.Directives, directive)
	}
	return cfg
}

// SetDirective replaces an existing Permissions-Policy directive with the same
// Name in place, or appends directive if not already present.
func (c *PermissionsPolicyConfig) SetDirective(directive PermissionsDirective) {
	if idx := slices.IndexFunc(c.Directives, func(d PermissionsDirective) bool { return d.Name == directive.Name }); idx >= 0 {
		c.Directives[idx] = directive
		return
	}
	c.Directives = append(c.Directives, directive)
}

// SetDirective replaces an existing CSP directive with the same Name in place,
// or appends directive if not already present.
func (c *CSPConfig) SetDirective(directive CSPDirective) {
	if idx := slices.IndexFunc(c.Directives, func(d CSPDirective) bool { return d.Name == directive.Name }); idx >= 0 {
		c.Directives[idx] = directive
		return
	}
	c.Directives = append(c.Directives, directive)
}

// Clone returns a deep copy that can be changed independently of c.
func (c Config) Clone() Config {
	c.Reporting = slices.Clone(c.Reporting)
	c.ClearSiteData.order = slices.Clone(c.ClearSiteData.order)
	c.PermissionsPolicy.Directives = slices.Clone(c.PermissionsPolicy.Directives)
	for i := range c.PermissionsPolicy.Directives {
		directive := &c.PermissionsPolicy.Directives[i]
		directive.Origins = slices.Clone(directive.Origins)
	}
	c.CSP.ReportURI = slices.Clone(c.CSP.ReportURI)
	c.CSP.TrustedTypes.Policies = slices.Clone(c.CSP.TrustedTypes.Policies)
	c.CSP.Sandbox.order = slices.Clone(c.CSP.Sandbox.order)
	c.CSP.Directives = slices.Clone(c.CSP.Directives)
	for i := range c.CSP.Directives {
		directive := &c.CSP.Directives[i]
		directive.keywordOrder = slices.Clone(directive.keywordOrder)
		directive.Allow = slices.Clone(directive.Allow)
		directive.Schemes = slices.Clone(directive.Schemes)
		directive.Nonces = slices.Clone(directive.Nonces)
		directive.Hashes = slices.Clone(directive.Hashes)
		for j := range directive.Hashes {
			directive.Hashes[j].Values = slices.Clone(directive.Hashes[j].Values)
		}
	}
	return c
}
