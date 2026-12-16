package posture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"warden/api/internal/store/sqlc"
)

const (
	VerificationPrefix = "warden-verify="
	WellKnownPath      = "/.well-known/warden-verify.txt"
	maxWellKnownBytes  = 4 * 1024
)

// ErrVerificationFailed indicates that the expected verification token was not found on the target.
var ErrVerificationFailed = errors.New("domain ownership verification failed")

// TXTResolver abstracts DNS TXT lookups so tests never perform live DNS queries.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type netTXTResolver struct{}

func (netTXTResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

// Verifier checks target ownership via DNS TXT or /.well-known/warden-verify.txt.
type Verifier struct {
	AllowPrivate bool
	DNS          TXTResolver
	HTTPClient   *http.Client
}

func (v *Verifier) Verify(ctx context.Context, targetURL, token string, method sqlc.TargetVerificationMethod) error {
	u, err := ValidateTargetURL(targetURL)
	if err != nil {
		return err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return fmt.Errorf("%w: empty verification token", ErrVerificationFailed)
	}
	expected := VerificationPrefix + token

	switch method {
	case sqlc.TargetVerificationMethodDnsTxt:
		dns := v.DNS
		if dns == nil {
			dns = netTXTResolver{}
		}
		host := strings.TrimSuffix(u.Hostname(), ".")
		for _, lookupName := range []string{"_warden-verify." + host, host} {
			records, err := dns.LookupTXT(ctx, lookupName)
			if err != nil {
				continue
			}
			for _, rec := range records {
				if strings.TrimSpace(rec) == expected {
					return nil
				}
			}
		}
		return fmt.Errorf("%w: TXT record %q not found on _warden-verify.%s or %s", ErrVerificationFailed, expected, host, host)

	case sqlc.TargetVerificationMethodWellKnown:
		client := v.HTTPClient
		if client == nil {
			client = NewSafeHTTPClient(v.AllowPrivate, true, nil)
		}
		verifyURL := fmt.Sprintf("%s://%s%s", u.Scheme, u.Host, WellKnownPath)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "Warden-Verifier/1.0")

		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrVerificationFailed, err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%w: %s returned HTTP %d", ErrVerificationFailed, verifyURL, resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxWellKnownBytes))
		if err != nil {
			return fmt.Errorf("%w: failed to read %s", ErrVerificationFailed, verifyURL)
		}
		for _, line := range strings.Split(string(body), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == expected || trimmed == token {
				return nil
			}
		}
		return fmt.Errorf("%w: expected %q in %s", ErrVerificationFailed, expected, verifyURL)

	default:
		return fmt.Errorf("unsupported verification method %q", method)
	}
}
