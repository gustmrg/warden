package safenet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

var (
	// ErrPrivateTargetBlocked is returned when a target resolves to a private, loopback, or link-local address.
	ErrPrivateTargetBlocked = errors.New("target resolves to a private, loopback, or link-local network address")
	// ErrInvalidTargetURL is returned when a target URL is malformed or uses a disallowed scheme.
	ErrInvalidTargetURL = errors.New("target URL must be a valid http:// or https:// URL")
	// ErrHTTPSRequired is returned when an integration URL does not use https://.
	ErrHTTPSRequired = errors.New("integration URL must use https://")
	// ErrInvalidAllowlistHost is returned when a configured internal host allowlist entry is malformed.
	ErrInvalidAllowlistHost = errors.New("invalid allowed host entry")
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// HostAllowlist matches hostnames or IP literals explicitly approved by an administrator
// to reach internal/private network destinations.
type HostAllowlist struct {
	exact    map[string]struct{}
	suffixes []string
}

// ValidateAllowlistEntry checks and normalizes a single allowlist pattern:
// an exact hostname ("gitlab.internal.corp"), an IP ("10.0.1.5"), or a wildcard suffix ("*.internal.corp").
func ValidateAllowlistEntry(raw string) (string, error) {
	entry := strings.ToLower(strings.TrimSpace(raw))
	entry = strings.TrimSuffix(entry, ".")
	if entry == "" {
		return "", fmt.Errorf("%w: empty entry", ErrInvalidAllowlistHost)
	}
	if strings.ContainsAny(entry, " \t\r\n/:@?#") {
		return "", fmt.Errorf("%w: %q must be a bare host or *.domain pattern without scheme, port, or path", ErrInvalidAllowlistHost, raw)
	}
	if strings.HasPrefix(entry, "*.") {
		rest := entry[2:]
		if rest == "" || strings.Contains(rest, "*") || strings.HasPrefix(rest, ".") {
			return "", fmt.Errorf("%w: invalid wildcard %q", ErrInvalidAllowlistHost, raw)
		}
		return entry, nil
	}
	if strings.Contains(entry, "*") {
		return "", fmt.Errorf("%w: wildcard is only supported as a leading *.domain prefix (%q)", ErrInvalidAllowlistHost, raw)
	}
	return entry, nil
}

// ParseHostAllowlist builds a HostAllowlist from normalized or raw entries.
func ParseHostAllowlist(entries []string) (HostAllowlist, error) {
	al := HostAllowlist{
		exact: make(map[string]struct{}, len(entries)),
	}
	for _, raw := range entries {
		norm, err := ValidateAllowlistEntry(raw)
		if err != nil {
			return HostAllowlist{}, err
		}
		if strings.HasPrefix(norm, "*.") {
			al.suffixes = append(al.suffixes, norm[1:]) // ".domain"
		} else {
			al.exact[norm] = struct{}{}
		}
	}
	return al, nil
}

// Matches reports whether host is explicitly approved by the allowlist.
func (a HostAllowlist) Matches(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if _, ok := a.exact[h]; ok {
		return true
	}
	for _, suffix := range a.suffixes {
		if len(h) > len(suffix) && strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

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

// ValidateIntegrationURL checks that raw is a valid https:// URL without embedded credentials.
// If the hostname is a private/internal IP literal, it must appear in allowlist.
func ValidateIntegrationURL(raw string, allowlist HostAllowlist) (*url.URL, error) {
	u, err := ValidateTargetURL(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, ErrHTTPSRequired
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(ip) && !allowlist.Matches(host) {
			return nil, fmt.Errorf("%w (%s)", ErrPrivateTargetBlocked, ip.String())
		}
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

// LoadRootCAs loads the system cert pool and appends PEM certificates from caCertFile when non-empty.
func LoadRootCAs(caCertFile string) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if strings.TrimSpace(caCertFile) == "" {
		return pool, nil
	}
	pemBytes, err := os.ReadFile(caCertFile)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate file %q: %w", caCertFile, err)
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid PEM certificates found in %q", caCertFile)
	}
	return pool, nil
}

// TransportOptions controls SSRF defense, host allowlisting, and TLS validation.
type TransportOptions struct {
	AllowPrivate bool
	AllowedHosts HostAllowlist
	TLSConfig    *tls.Config
	// Optional DNS lookup hook for deterministic unit tests.
	LookupIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// NewTransport builds an http.Transport that validates resolved IPs before dialing
// (preventing SSRF and DNS rebinding) and enforces TLS 1.2+.
func NewTransport(opts TransportOptions) *http.Transport {
	var tlsCfg *tls.Config
	if opts.TLSConfig != nil {
		tlsCfg = opts.TLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.MinVersion == 0 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}

	lookup := opts.LookupIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}

	dialContext := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", address, err)
		}
		hostAllowed := opts.AllowPrivate || opts.AllowedHosts.Matches(host)

		var addrs []netip.Addr
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			addrs = []netip.Addr{ip}
		} else {
			resolved, lookupErr := lookup(ctx, "ip", host)
			if lookupErr != nil {
				return nil, lookupErr
			}
			if len(resolved) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			addrs = resolved
		}

		// Reject if any resolved address is private unless this host is explicitly allowed.
		for _, ip := range addrs {
			if IsBlockedIP(ip) && !hostAllowed {
				return nil, fmt.Errorf("%w (%s)", ErrPrivateTargetBlocked, ip.String())
			}
		}

		dialer := &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 15 * time.Second,
			Control: func(_ string, target string, _ syscall.RawConn) error {
				if hostAllowed {
					return nil
				}
				ipStr, _, splitErr := net.SplitHostPort(target)
				if splitErr != nil {
					return fmt.Errorf("invalid dial address %q: %w", target, splitErr)
				}
				ip, parseErr := netip.ParseAddr(ipStr)
				if parseErr != nil {
					return fmt.Errorf("invalid remote IP %q: %w", ipStr, parseErr)
				}
				if IsBlockedIP(ip) {
					return fmt.Errorf("%w (%s)", ErrPrivateTargetBlocked, ip.String())
				}
				return nil
			},
		}

		var lastErr error
		for _, ip := range addrs {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}

	return &http.Transport{
		DialContext:           dialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConns:          4,
		DisableCompression:    false,
	}
}

// NewHTTPClient builds an HTTP client with SSRF protection, strict timeouts, and bounded redirects.
func NewHTTPClient(opts TransportOptions, followRedirects bool) *http.Client {
	client := &http.Client{
		Transport: NewTransport(opts),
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

// SafeTransport returns an http.Transport with default SSRF defense (no allowlist).
func SafeTransport(allowPrivate bool, tlsCfg *tls.Config) *http.Transport {
	return NewTransport(TransportOptions{
		AllowPrivate: allowPrivate,
		TLSConfig:    tlsCfg,
	})
}

// NewSafeHTTPClient builds an HTTP client with default SSRF defense (no allowlist).
func NewSafeHTTPClient(allowPrivate bool, followRedirects bool, tlsCfg *tls.Config) *http.Client {
	return NewHTTPClient(TransportOptions{
		AllowPrivate: allowPrivate,
		TLSConfig:    tlsCfg,
	}, followRedirects)
}
