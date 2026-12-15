// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import (
	"errors"
	"fmt"
	"io"
	"net/http"
)

// Version is the version of this module.
const Version = "0.1.0"

// Header is a name and value from PHP's SecureHeaders::headers.
type Header struct {
	Name  string
	Value string
}

// SecureHeaders is the Go counterpart of PHP's SecureHeaders. A constructed instance
// holds an independent configuration and can be shared by concurrent requests.
type SecureHeaders struct {
	cfg Config
}

// New validates cfg and constructs a SecureHeaders, corresponding to PHP's SecureHeaders constructor.
func New(cfg Config) (*SecureHeaders, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &SecureHeaders{cfg: cfg.Clone()}, nil
}

// FromJSON constructs a SecureHeaders from the JSON equivalent of a PHP configuration array.
func FromJSON(data []byte) (*SecureHeaders, error) {
	cfg, err := ParseConfigJSON(data)
	if err != nil {
		return nil, err
	}
	return &SecureHeaders{cfg: cfg}, nil
}

// FromFile loads a JSON configuration file (bounded to 1 MiB) and constructs a SecureHeaders,
// corresponding to PHP's SecureHeaders::fromFile.
func FromFile(path string) (*SecureHeaders, error) {
	cfg, err := LoadConfigFile(path)
	if err != nil {
		return nil, err
	}
	return &SecureHeaders{cfg: cfg}, nil
}

// LoadConfigFile reads and parses a JSON configuration file bounded to 1 MiB.
// On Unix platforms it opens with O_NONBLOCK before verifying the descriptor is
// a regular file so a named pipe cannot block startup.
func LoadConfigFile(path string) (Config, error) {
	file, err := openRegularFile(path)
	if err != nil {
		var target *Error
		if errors.As(err, &target) {
			return Config{}, err
		}
		return Config{}, &Error{Kind: ErrInvalidConfig, Field: "file", Message: "could not open configuration file", Cause: err}
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil {
		return Config{}, &Error{Kind: ErrInvalidConfig, Field: "file", Message: fmt.Sprintf("could not read configuration file: %v", err), Cause: err}
	}
	if len(data) > maxConfigBytes {
		return Config{}, &Error{Kind: ErrInvalidJSON, Field: "file", Message: "configuration exceeds 1 MiB"}
	}
	return ParseConfigJSON(data)
}

// Config returns a deep copy of the validated configuration held by s.
func (s *SecureHeaders) Config() Config {
	return s.cfg.Clone()
}

// Headers returns the ordered headers from PHP's SecureHeaders::headers, without request nonces.
func (s *SecureHeaders) Headers() []Header {
	return s.headers(nonceSnapshot{})
}

// HeadersWithNonces returns the ordered headers from PHP's SecureHeaders::headers, with a snapshot
// of the supplied request nonces. A nil store includes only configured nonces.
func (s *SecureHeaders) HeadersWithNonces(store *NonceStore) ([]Header, error) {
	nonces := store.snapshot()
	for _, values := range [][]string{nonces.script, nonces.style} {
		for _, nonce := range values {
			if err := validateNonce(nonce); err != nil {
				return nil, err
			}
		}
	}
	return s.headers(nonces), nil
}

func (s *SecureHeaders) headers(nonces nonceSnapshot) []Header {
	c := &s.cfg
	candidates := []Header{
		{"Reporting-Endpoints", buildReporting(c.Reporting)},
		c.CSP.header(nonces),
		{"Permissions-Policy", c.PermissionsPolicy.header()},
		{"Strict-Transport-Security", c.HSTS.header()},
		{"Expect-CT", c.ExpectCT.header()},
		{"Clear-Site-Data", c.ClearSiteData.header()},
		{"NEL", c.NEL.header()},
	}
	candidates = append(candidates, c.miscellaneous()...)
	headers := candidates[:0]
	for _, header := range candidates {
		if header.Value != "" {
			headers = append(headers, header)
		}
	}
	return headers
}

func (c *Config) miscellaneous() []Header {
	return []Header{
		{"X-Content-Type-Options", c.XContentTypeOptions},
		{"X-DNS-Prefetch-Control", c.XDNSPrefetchControl},
		{"X-Download-Options", c.XDownloadOptions},
		{"X-Frame-Options", c.XFrameOptions},
		{"X-Permitted-Cross-Domain-Policies", c.XPermittedCrossDomainPolicies},
		{"X-Powered-By", c.XPoweredBy},
		{"X-XSS-Protection", c.XXSSProtection},
		{"Referrer-Policy", c.ReferrerPolicy},
		{"Server", c.Server},
		{"Cross-Origin-Embedder-Policy", c.CrossOriginEmbedderPolicy},
		{"Cross-Origin-Opener-Policy", c.CrossOriginOpenerPolicy},
		{"Cross-Origin-Resource-Policy", c.CrossOriginResourcePolicy},
	}
}

// HeaderMap returns PHP's SecureHeaders::headers as an independent map, without request nonces.
func (s *SecureHeaders) HeaderMap() map[string]string {
	headers := s.Headers()
	values := make(map[string]string, len(headers))
	for _, header := range headers {
		values[header.Name] = header.Value
	}
	return values
}

// Apply writes the configured security headers to h, corresponding to PHP's SecureHeaders::send.
// It preserves application header values by default and applies configured removal rules.
func (s *SecureHeaders) Apply(h http.Header, store *NonceStore) error {
	if h == nil {
		return &Error{Kind: ErrInvalidConfig, Field: "headers", Message: "destination header map is nil"}
	}
	headers, err := s.HeadersWithNonces(store)
	if err != nil {
		return err
	}
	if s.cfg.RemoveServerHeader && s.cfg.Server == "" {
		deleteHeader(h, "Server")
	}
	if s.cfg.RemoveXPoweredBy && s.cfg.XPoweredBy == "" {
		deleteHeader(h, "X-Powered-By")
	}
	for _, header := range headers {
		if s.cfg.OverwriteExisting {
			deleteHeader(h, header.Name)
		} else if hasHeaderValues(h, header.Name) {
			continue
		}
		h.Set(header.Name, header.Value)
	}
	return nil
}

func deleteHeader(h http.Header, name string) {
	for key := range h {
		if asciiEqualFold(key, name) {
			delete(h, key)
		}
	}
}

func hasHeaderValues(h http.Header, name string) bool {
	for key, values := range h {
		if len(values) != 0 && asciiEqualFold(key, name) {
			return true
		}
	}
	return false
}

// asciiEqualFold compares two HTTP header names using ASCII case folding only,
// so non-ASCII Unicode fold equivalents cannot suppress a real security header.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
