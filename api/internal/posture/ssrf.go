package posture

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

var (
	// ErrPrivateTargetBlocked is returned when a target resolves to a private, loopback, or link-local address.
	ErrPrivateTargetBlocked = errors.New("target resolves to a private, loopback, or link-local network address")
	// ErrInvalidTargetURL is returned when a target URL is malformed or uses a disallowed scheme.
	ErrInvalidTargetURL = errors.New("target URL must be a valid http:// or https:// URL")
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// ValidateTargetURL checks that raw is a valid http or https URL with a non-empty hostname and no credentials.
func ValidateTargetURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, ErrInvalidTargetURL
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, ErrInvalidTargetURL
	}
	if u.Hostname() == "" || u.User != nil {
		return nil, ErrInvalidTargetURL
	}
	return u, nil
}

// IsBlockedIP reports whether ip belongs to a non-public range that must be blocked for SSRF defense.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	if addr.Is4() {
		if cgnatPrefix.Contains(addr) || benchPrefix.Contains(addr) {
			return true
		}
	}
	return false
}

// SafeTransport returns an http.Transport that verifies resolved remote IPs at socket-connect time
// to prevent SSRF and DNS rebinding attacks.
func SafeTransport(allowPrivate bool, tlsCfg *tls.Config) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 15 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if allowPrivate {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("invalid dial address %q: %w", address, err)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("invalid remote IP %q: %w", host, err)
			}
			if IsBlockedIP(addr) {
				return fmt.Errorf("%w (%s)", ErrPrivateTargetBlocked, addr.String())
			}
			return nil
		},
	}

	return &http.Transport{
		DialContext:           dialer.DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConns:          4,
		DisableCompression:    false,
	}
}

// NewSafeHTTPClient builds an HTTP client with SSRF protection, strict timeouts, and bounded redirects.
func NewSafeHTTPClient(allowPrivate bool, followRedirects bool, tlsCfg *tls.Config) *http.Client {
	client := &http.Client{
		Transport: SafeTransport(allowPrivate, tlsCfg),
		Timeout:   15 * time.Second,
	}
	if !followRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return errors.New("disallowed redirect scheme")
			}
			return nil
		}
	}
	return client
}
