package laravelsecureheaders

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/bowerbird-si/laravel-go-secure-headers"
	"go.laravel.com/config"
)

// Config holds PHP's config/secure-headers.php policy and the adapter settings.
// [New] loads SECURE_HEADERS_* environment variables before applying callbacks.
type Config struct {
	// Policy holds the settings from PHP's config/secure-headers.php.
	Policy secureheaders.Config

	// AttachGlobal installs [Middleware] in the global stack in place of
	// Laravel for Go's built-in security headers middleware.
	AttachGlobal bool

	// MaxNonces caps generated nonces per request and target. Zero disables
	// generation. A negative value selects the default limit of 64.
	MaxNonces int

	// NonceGenerator overrides nonce generation when APP_ENV is testing.
	// It must support concurrent requests and return standard base64.
	NonceGenerator func() (string, error)
}

// DefaultConfig returns the defaults from PHP's config/secure-headers.php,
// with global middleware enabled and a per-target nonce limit of 64.
func DefaultConfig() Config {
	return Config{
		Policy:       secureheaders.DefaultConfig(),
		AttachGlobal: true,
		MaxNonces:    64,
	}
}

// Validate checks the policy from PHP's config/secure-headers.php.
func (c Config) Validate() error { return c.Policy.Validate() }

// Clone returns an independent copy of the policy and retains the generator callback.
func (c Config) Clone() Config {
	c.Policy = c.Policy.Clone()
	return c
}

// String formats adapter settings without exposing policy values or the generator.
func (c Config) String() string {
	return fmt.Sprintf("laravelsecureheaders.Config{AttachGlobal:%t, MaxNonces:%d}", c.AttachGlobal, c.MaxNonces)
}

// GoString formats the same adapter settings as [Config.String] for %#v.
func (c Config) GoString() string { return c.String() }

// LogValue formats the same adapter settings as [Config.String] for slog.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

func (c *Config) readFrom(env *config.Env) {
	c.Policy = env.Value("SECURE_HEADERS_CONFIG_FILE", c.Policy, readPolicyFile)
	policy := &c.Policy
	policy.Server = env.String("SECURE_HEADERS_SERVER", policy.Server)
	policy.XContentTypeOptions = env.String("SECURE_HEADERS_X_CONTENT_TYPE_OPTIONS", policy.XContentTypeOptions)
	policy.XDNSPrefetchControl = env.String("SECURE_HEADERS_X_DNS_PREFETCH_CONTROL", policy.XDNSPrefetchControl)
	policy.XDownloadOptions = env.String("SECURE_HEADERS_X_DOWNLOAD_OPTIONS", policy.XDownloadOptions)
	policy.XFrameOptions = env.String("SECURE_HEADERS_X_FRAME_OPTIONS", policy.XFrameOptions)
	policy.XPermittedCrossDomainPolicies = env.String("SECURE_HEADERS_X_PERMITTED_CROSS_DOMAIN_POLICIES", policy.XPermittedCrossDomainPolicies)
	policy.XPoweredBy = env.String("SECURE_HEADERS_X_POWERED_BY", policy.XPoweredBy)
	policy.XXSSProtection = env.String("SECURE_HEADERS_X_XSS_PROTECTION", policy.XXSSProtection)
	policy.ReferrerPolicy = env.String("SECURE_HEADERS_REFERRER_POLICY", policy.ReferrerPolicy)
	policy.CrossOriginEmbedderPolicy = env.String("SECURE_HEADERS_COEP", policy.CrossOriginEmbedderPolicy)
	policy.CrossOriginOpenerPolicy = env.String("SECURE_HEADERS_COOP", policy.CrossOriginOpenerPolicy)
	policy.CrossOriginResourcePolicy = env.String("SECURE_HEADERS_CORP", policy.CrossOriginResourcePolicy)

	policy.RemoveServerHeader = env.Value("SECURE_HEADERS_REMOVE_SERVER_HEADER", policy.RemoveServerHeader, parseBool)
	policy.RemoveXPoweredBy = env.Value("SECURE_HEADERS_REMOVE_X_POWERED_BY", policy.RemoveXPoweredBy, parseBool)
	policy.OverwriteExisting = env.Value("SECURE_HEADERS_OVERWRITE_EXISTING", policy.OverwriteExisting, parseBool)
	policy.HSTS.Enable = env.Value("SECURE_HEADERS_HSTS_ENABLE", policy.HSTS.Enable, parseBool)
	policy.HSTS.MaxAge = env.Value("SECURE_HEADERS_HSTS_MAX_AGE", policy.HSTS.MaxAge, parseMaxAge)
	policy.HSTS.IncludeSubDomains = env.Value("SECURE_HEADERS_HSTS_INCLUDE_SUB_DOMAINS", policy.HSTS.IncludeSubDomains, parseBool)
	policy.HSTS.Preload = env.Value("SECURE_HEADERS_HSTS_PRELOAD", policy.HSTS.Preload, parseBool)
	policy.CSP.Enable = env.Value("SECURE_HEADERS_CSP_ENABLE", policy.CSP.Enable, parseBool)
	policy.CSP.ReportOnly = env.Value("SECURE_HEADERS_CSP_REPORT_ONLY", policy.CSP.ReportOnly, parseBool)
	policy.PermissionsPolicy.Enable = env.Value("SECURE_HEADERS_PERMISSIONS_POLICY_ENABLE", policy.PermissionsPolicy.Enable, parseBool)
	policy.ClearSiteData.Enable = env.Value("SECURE_HEADERS_CLEAR_SITE_DATA_ENABLE", policy.ClearSiteData.Enable, parseBool)
	c.AttachGlobal = env.Value("SECURE_HEADERS_ATTACH_GLOBAL", c.AttachGlobal, parseBool)
}

func parseBool(raw string) (bool, error) {
	switch strings.ToLower(raw) {
	case "true", "1", "on", "yes":
		return true, nil
	case "false", "0", "off", "no":
		return false, nil
	default:
		return false, errors.New("isn't a boolean (true, false, 1, 0, on, off, yes, or no)")
	}
}

func parseMaxAge(raw string) (int64, error) {
	age, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, errors.New("isn't a whole number of seconds")
	}
	return age, nil
}

func readPolicyFile(path string) (secureheaders.Config, error) {
	return secureheaders.LoadConfigFile(path)
}
