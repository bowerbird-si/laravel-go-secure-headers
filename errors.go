package secureheaders

import "errors"

var (
	// ErrInvalidConfig identifies invalid security policy settings.
	ErrInvalidConfig = errors.New("invalid security header configuration")
	// ErrHeaderInjection identifies an ASCII control byte in a header input.
	ErrHeaderInjection = errors.New("control character in header input")
	// ErrInvalidHSTSPreload identifies an enabled preload policy without a qualifying max age or subdomain setting.
	ErrInvalidHSTSPreload = errors.New("invalid HSTS preload configuration")
	// ErrInvalidNonce identifies an invalid nonce value, target, or store operation.
	ErrInvalidNonce = errors.New("invalid CSP nonce")
	// ErrInvalidHash identifies an invalid CSP hash. The PHP builder silently skips malformed hashes.
	ErrInvalidHash = errors.New("invalid CSP hash")
	// ErrInvalidURL identifies an invalid URL where configuration requires one.
	ErrInvalidURL = errors.New("invalid URL")
	// ErrInvalidJSON identifies malformed, oversized, or incorrectly shaped JSON configuration.
	ErrInvalidJSON = errors.New("invalid security header configuration JSON")
)

// Error describes a configuration or nonce error without embedding the input value.
type Error struct {
	// Kind is the category tested with errors.Is.
	Kind error
	// Field is the configuration path or operation associated with the error.
	Field string
	// Message gives additional context about the failure.
	Message string
	// Cause is the underlying error, when available.
	Cause error
}

// Error returns a description of the failure.
func (e *Error) Error() string {
	message := "secureheaders"
	if e.Field != "" {
		message += ": " + e.Field
	}
	if e.Kind != nil {
		message += ": " + e.Kind.Error()
	}
	if e.Message != "" {
		message += ": " + e.Message
	}
	return message
}

// Unwrap returns the underlying error, or Kind when there is no underlying error.
func (e *Error) Unwrap() error {
	if e.Cause != nil {
		return e.Cause
	}
	return e.Kind
}

// Is reports whether target matches the error category.
func (e *Error) Is(target error) bool {
	return e.Kind == target
}
