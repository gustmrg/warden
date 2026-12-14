package posture

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"warden/api/internal/sarif"
	"warden/api/internal/store/sqlc"
)

const (
	ToolName    = "warden-http-tls"
	ToolVersion = "1.0.0"

	maxAuditBodyBytes = 64 * 1024
	minHSTSMaxAgeSec  = 15552000 // 180 days
	corsCheckOrigin   = "https://warden-cors-check.invalid"
)

var (
	serverVersionRegex = regexp.MustCompile(`[0-9]+\.[0-9]+`)
	hstsMaxAgeRegex    = regexp.MustCompile(`(?i)\bmax-age\s*=\s*(\d+)`)
)

// AuthConfig holds optional decrypted test-account authentication headers for authenticated posture/DAST probes.
type AuthConfig struct {
	HeaderName  string `json:"headerName,omitempty"`
	HeaderValue string `json:"headerValue,omitempty"`
}

// Auditor performs passive, non-destructive HTTP/TLS security posture checks.
type Auditor struct {
	AllowPrivate bool
	// TLSConfig is optional (used in tests with httptest.NewTLSServer's custom CA pool).
	TLSConfig *tls.Config
	Now       func() time.Time
}

func (a *Auditor) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

// Audit executes passive HTTP/TLS checks against targetURL and returns normalized posture findings.
func (a *Auditor) Audit(ctx context.Context, targetURL string, auth *AuthConfig) ([]sarif.Finding, error) {
	parsed, err := ValidateTargetURL(targetURL)
	if err != nil {
		return nil, err
	}
	normalizedTarget := parsed.String()

	var findings []sarif.Finding
	add := func(ruleID, title, desc string, sev sqlc.Severity, cwe, owasp, evidence, remediation string) {
		var cwePtr, owaspPtr, evPtr, remPtr *string
		if cwe != "" {
			cwePtr = &cwe
		}
		if owasp != "" {
			owaspPtr = &owasp
		}
		if evidence != "" {
			evPtr = &evidence
		}
		if remediation != "" {
			remPtr = &remediation
		}
		method := http.MethodGet
		findings = append(findings, sarif.Finding{
			Category:         sqlc.SecurityFindingCategoryPosture,
			Fingerprint:      postureFingerprint(normalizedTarget, ruleID),
			RuleID:           ruleID,
			Title:            title,
			Description:      desc,
			Severity:         sev,
			CWEID:            cwePtr,
			OWASPCategory:    owaspPtr,
			Location:         normalizedTarget,
			Method:           &method,
			EvidenceRedacted: evPtr,
			Remediation:      remPtr,
		})
	}

	// 1. Probe initial URL without auto-redirect to detect HTTP->HTTPS enforcement.
	noRedirectClient := NewSafeHTTPClient(a.AllowPrivate, false, a.TLSConfig)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, normalizedTarget, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Warden-Posture-Audit/1.0")
	applyAuthHeader(req, auth)

	resp, err := noRedirectClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request target %s: %w", normalizedTarget, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAuditBodyBytes))
	resp.Body.Close()

	if parsed.Scheme == "http" {
		loc := resp.Header.Get("Location")
		redirectsToHTTPS := resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.HasPrefix(strings.ToLower(loc), "https://")
		if !redirectsToHTTPS {
			add(
				"posture.http.no-https-redirect",
				"Plaintext HTTP endpoint does not redirect to HTTPS",
				"The target URL responds over unencrypted HTTP without redirecting clients to HTTPS.",
				sqlc.SeverityHigh,
				"CWE-319",
				"A02:2021",
				fmt.Sprintf("HTTP %d (Location: %q)", resp.StatusCode, loc),
				"Redirect all HTTP traffic to HTTPS with a 301/308 status code and enable HSTS.",
			)
		}
	}

	// 2. Follow redirects (up to 5 hops) for final response headers, cookies, and TLS state.
	client := NewSafeHTTPClient(a.AllowPrivate, true, a.TLSConfig)
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, normalizedTarget, nil)
	if err != nil {
		return nil, err
	}
	req2.Header.Set("User-Agent", "Warden-Posture-Audit/1.0")
	req2.Header.Set("Origin", corsCheckOrigin)
	applyAuthHeader(req2, auth)

	finalResp, err := client.Do(req2)
	if err != nil {
		return nil, fmt.Errorf("fetch target %s: %w", normalizedTarget, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(finalResp.Body, maxAuditBodyBytes))
	finalResp.Body.Close()

	isHTTPS := finalResp.Request != nil && finalResp.Request.URL.Scheme == "https"

	// 3. TLS version & certificate checks.
	if finalResp.TLS != nil {
		if finalResp.TLS.Version < tls.VersionTLS12 {
			add(
				"posture.tls.weak-version",
				"Outdated TLS protocol version negotiated",
				"The server negotiated a deprecated TLS version lower than TLS 1.2.",
				sqlc.SeverityHigh,
				"CWE-327",
				"A02:2021",
				fmt.Sprintf("Negotiated TLS version: 0x%x", finalResp.TLS.Version),
				"Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 or TLS 1.3.",
			)
		}
		if len(finalResp.TLS.PeerCertificates) > 0 {
			leaf := finalResp.TLS.PeerCertificates[0]
			now := a.now()
			remaining := leaf.NotAfter.Sub(now)
			switch {
			case remaining <= 0:
				add(
					"posture.tls.cert-expired",
					"TLS certificate has expired",
					fmt.Sprintf("The leaf certificate for %s expired on %s.", leaf.Subject.CommonName, leaf.NotAfter.UTC().Format(time.RFC3339)),
					sqlc.SeverityCritical,
					"CWE-295",
					"A02:2021",
					fmt.Sprintf("NotAfter: %s", leaf.NotAfter.UTC().Format(time.RFC3339)),
					"Renew and deploy a valid TLS certificate immediately.",
				)
			case remaining <= 14*24*time.Hour:
				days := int(remaining.Hours() / 24)
				add(
					"posture.tls.cert-expiring-soon",
					"TLS certificate expires in less than 14 days",
					fmt.Sprintf("The leaf certificate expires in %d day(s) (%s).", days, leaf.NotAfter.UTC().Format(time.RFC3339)),
					sqlc.SeverityHigh,
					"CWE-295",
					"A02:2021",
					fmt.Sprintf("NotAfter: %s", leaf.NotAfter.UTC().Format(time.RFC3339)),
					"Renew the TLS certificate before expiration and automate renewals.",
				)
			case remaining <= 30*24*time.Hour:
				days := int(remaining.Hours() / 24)
				add(
					"posture.tls.cert-expiring-30d",
					"TLS certificate expires within 30 days",
					fmt.Sprintf("The leaf certificate expires in %d day(s) (%s).", days, leaf.NotAfter.UTC().Format(time.RFC3339)),
					sqlc.SeverityMedium,
					"CWE-295",
					"A02:2021",
					fmt.Sprintf("NotAfter: %s", leaf.NotAfter.UTC().Format(time.RFC3339)),
					"Schedule TLS certificate renewal before expiration.",
				)
			}
		}
	}

	h := finalResp.Header

	// 4. HSTS on HTTPS endpoints.
	if isHTTPS {
		hsts := strings.TrimSpace(h.Get("Strict-Transport-Security"))
		if hsts == "" {
			add(
				"posture.headers.missing-hsts",
				"Missing Strict-Transport-Security (HSTS) header",
				"HTTPS responses do not include a Strict-Transport-Security header to prevent protocol downgrade attacks.",
				sqlc.SeverityMedium,
				"CWE-319",
				"A05:2021",
				"Header Strict-Transport-Security absent",
				"Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses.",
			)
		} else if m := hstsMaxAgeRegex.FindStringSubmatch(hsts); len(m) == 2 {
			if maxAge, err := strconv.Atoi(m[1]); err == nil && maxAge < minHSTSMaxAgeSec {
				add(
					"posture.headers.weak-hsts",
					"Strict-Transport-Security max-age is too short",
					fmt.Sprintf("The HSTS max-age is %d seconds, below the recommended 180-day minimum (%d seconds).", maxAge, minHSTSMaxAgeSec),
					sqlc.SeverityLow,
					"CWE-319",
					"A05:2021",
					"Strict-Transport-Security: "+hsts,
					"Increase HSTS max-age to at least 15552000 (180 days), ideally 31536000 (1 year).",
				)
			}
		}
	}

	// 5. Content-Security-Policy.
	csp := strings.TrimSpace(h.Get("Content-Security-Policy"))
	if csp == "" {
		add(
			"posture.headers.missing-csp",
			"Missing Content-Security-Policy (CSP) header",
			"The response does not define a Content-Security-Policy header to restrict script and resource origins.",
			sqlc.SeverityMedium,
			"CWE-693",
			"A05:2021",
			"Header Content-Security-Policy absent",
			"Define a restrictive Content-Security-Policy appropriate for this application.",
		)
	}

	// 6. X-Content-Type-Options.
	xcto := strings.ToLower(strings.TrimSpace(h.Get("X-Content-Type-Options")))
	if xcto != "nosniff" {
		add(
			"posture.headers.missing-x-content-type-options",
			"Missing or invalid X-Content-Type-Options header",
			"The response does not set `X-Content-Type-Options: nosniff`, allowing browsers to MIME-sniff content types.",
			sqlc.SeverityLow,
			"CWE-693",
			"A05:2021",
			fmt.Sprintf("X-Content-Type-Options: %q", h.Get("X-Content-Type-Options")),
			"Set `X-Content-Type-Options: nosniff` on all responses.",
		)
	}

	// 7. Clickjacking protection (X-Frame-Options or CSP frame-ancestors).
	xfo := strings.TrimSpace(h.Get("X-Frame-Options"))
	hasFrameAncestors := strings.Contains(strings.ToLower(csp), "frame-ancestors")
	if xfo == "" && !hasFrameAncestors {
		add(
			"posture.headers.missing-clickjacking-protection",
			"Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
			"Neither `X-Frame-Options` nor CSP `frame-ancestors` is set, allowing the page to be embedded in untrusted frames.",
			sqlc.SeverityLow,
			"CWE-1021",
			"A05:2021",
			"Neither X-Frame-Options nor CSP frame-ancestors present",
			"Set `X-Frame-Options: DENY` (or `SAMEORIGIN`) and/or CSP `frame-ancestors 'none'`.",
		)
	}

	// 8. Referrer-Policy.
	if strings.TrimSpace(h.Get("Referrer-Policy")) == "" {
		add(
			"posture.headers.missing-referrer-policy",
			"Missing Referrer-Policy header",
			"The response does not specify a Referrer-Policy header to limit URL path leakage across origins.",
			sqlc.SeverityLow,
			"CWE-200",
			"A05:2021",
			"Header Referrer-Policy absent",
			"Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
		)
	}

	// 9. Cookie security flags.
	for _, cookie := range finalResp.Cookies() {
		name := cookie.Name
		if isHTTPS && !cookie.Secure {
			add(
				"posture.cookies.missing-secure."+strings.ToLower(name),
				fmt.Sprintf("Cookie %q is missing the Secure attribute", name),
				fmt.Sprintf("The cookie %q was issued over HTTPS without the Secure flag, allowing transmission over plaintext HTTP.", name),
				sqlc.SeverityMedium,
				"CWE-614",
				"A05:2021",
				fmt.Sprintf("Set-Cookie: %s (Secure=false)", name),
				"Mark all cookies issued over HTTPS with the `Secure` attribute.",
			)
		}
		if !cookie.HttpOnly && looksSensitiveCookie(name) {
			add(
				"posture.cookies.missing-httponly."+strings.ToLower(name),
				fmt.Sprintf("Session cookie %q is missing the HttpOnly attribute", name),
				fmt.Sprintf("The cookie %q appears to hold session or auth state without `HttpOnly`, making it readable from client-side JavaScript.", name),
				sqlc.SeverityMedium,
				"CWE-1004",
				"A05:2021",
				fmt.Sprintf("Set-Cookie: %s (HttpOnly=false)", name),
				"Add the `HttpOnly` attribute to authentication and session cookies.",
			)
		}
		if cookie.SameSite == http.SameSiteNoneMode && !cookie.Secure {
			add(
				"posture.cookies.samesite-none-insecure."+strings.ToLower(name),
				fmt.Sprintf("Cookie %q sets SameSite=None without Secure", name),
				fmt.Sprintf("The cookie %q uses `SameSite=None` without `Secure`, which modern browsers reject or treat insecurely.", name),
				sqlc.SeverityLow,
				"CWE-1275",
				"A05:2021",
				fmt.Sprintf("Set-Cookie: %s (SameSite=None, Secure=false)", name),
				"Always pair `SameSite=None` with `Secure`, or prefer `SameSite=Lax` / `Strict`.",
			)
		}
	}

	// 10. Permissive CORS check.
	acao := strings.TrimSpace(h.Get("Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(h.Get("Access-Control-Allow-Credentials")), "true")
	if acao == corsCheckOrigin && acac {
		add(
			"posture.cors.arbitrary-origin-credentials",
			"CORS reflects arbitrary Origin with credentials enabled",
			"The endpoint reflects an untrusted Origin header in `Access-Control-Allow-Origin` while setting `Access-Control-Allow-Credentials: true`.",
			sqlc.SeverityHigh,
			"CWE-942",
			"A05:2021",
			fmt.Sprintf("Access-Control-Allow-Origin: %s; Access-Control-Allow-Credentials: true", acao),
			"Validate the Origin header against a strict allowlist of trusted origins before reflecting it or allowing credentials.",
		)
	} else if acao == "*" && acac {
		add(
			"posture.cors.wildcard-with-credentials",
			"CORS uses wildcard origin with credentials enabled",
			"The endpoint combines `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`.",
			sqlc.SeverityMedium,
			"CWE-942",
			"A05:2021",
			"Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
			"Replace the wildcard CORS origin with an explicit allowlist when credentials are enabled.",
		)
	}

	// 11. Version disclosure headers.
	if poweredBy := strings.TrimSpace(h.Get("X-Powered-By")); poweredBy != "" {
		add(
			"posture.headers.x-powered-by",
			"X-Powered-By header discloses server technology",
			"The response exposes runtime/framework information via the `X-Powered-By` header.",
			sqlc.SeverityLow,
			"CWE-200",
			"A05:2021",
			"X-Powered-By: "+poweredBy,
			"Remove the `X-Powered-By` response header in your application or reverse proxy.",
		)
	}
	if serverHdr := strings.TrimSpace(h.Get("Server")); serverHdr != "" && serverVersionRegex.MatchString(serverHdr) {
		add(
			"posture.headers.server-version",
			"Server header exposes software version",
			"The `Server` response header advertises a specific server version number.",
			sqlc.SeverityLow,
			"CWE-200",
			"A05:2021",
			"Server: "+serverHdr,
			"Suppress version numbers in the `Server` header (e.g., `server_tokens off;` in nginx).",
		)
	}

	return findings, nil
}

func applyAuthHeader(req *http.Request, auth *AuthConfig) {
	if auth == nil {
		return
	}
	name := strings.TrimSpace(auth.HeaderName)
	val := strings.TrimSpace(auth.HeaderValue)
	if name != "" && val != "" {
		req.Header.Set(name, val)
	}
}

func looksSensitiveCookie(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range []string{"session", "sess", "auth", "token", "jwt", "sid", "csrf", "warden"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func postureFingerprint(targetURL, ruleID string) string {
	sum := sha256.Sum256([]byte(ToolName + "|" + targetURL + "|" + ruleID))
	return hex.EncodeToString(sum[:])
}
