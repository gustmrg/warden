package posture

import (
	"crypto/tls"
	"net/http"
	"net/netip"
	"net/url"

	"warden/api/internal/safenet"
)

var (
	// ErrPrivateTargetBlocked is returned when a target resolves to a private, loopback, or link-local address.
	ErrPrivateTargetBlocked = safenet.ErrPrivateTargetBlocked
	// ErrInvalidTargetURL is returned when a target URL is malformed or uses a disallowed scheme.
	ErrInvalidTargetURL = safenet.ErrInvalidTargetURL
)

// ValidateTargetURL checks that raw is a valid http or https URL with a non-empty hostname and no credentials.
func ValidateTargetURL(raw string) (*url.URL, error) {
	return safenet.ValidateTargetURL(raw)
}

// IsBlockedIP reports whether ip belongs to a non-public range that must be blocked for SSRF defense.
func IsBlockedIP(addr netip.Addr) bool {
	return safenet.IsBlockedIP(addr)
}

// SafeTransport returns an http.Transport that verifies resolved remote IPs at socket-connect time
// to prevent SSRF and DNS rebinding attacks.
func SafeTransport(allowPrivate bool, tlsCfg *tls.Config) *http.Transport {
	return safenet.SafeTransport(allowPrivate, tlsCfg)
}

// NewSafeHTTPClient builds an HTTP client with SSRF protection, strict timeouts, and bounded redirects.
func NewSafeHTTPClient(allowPrivate bool, followRedirects bool, tlsCfg *tls.Config) *http.Client {
	return safenet.NewSafeHTTPClient(allowPrivate, followRedirects, tlsCfg)
}
