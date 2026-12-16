package posture

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"warden/api/internal/store/sqlc"
)

func TestIsBlockedIP(t *testing.T) {
	cases := []struct {
		ip      string
		blocked bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.5", true},
		{"172.16.1.10", true},
		{"192.168.1.1", true},
		{"169.254.169.254", true},
		{"100.64.0.1", true},
		{"0.0.0.0", true},
		{"::1", true},
		{"fe80::1", true},
		{"fc00::1", true},
		{"93.184.216.34", false},
		{"1.1.1.1", false},
		{"2606:2800:220:1:248:1893:25c8:1946", false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := IsBlockedIP(addr); got != tc.blocked {
			t.Errorf("IsBlockedIP(%s) = %v, want %v", tc.ip, got, tc.blocked)
		}
	}
}

func TestAuditor_BlocksLoopbackByDefault(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	auditor := &Auditor{AllowPrivate: false}
	_, err := auditor.Audit(context.Background(), ts.URL, nil)
	if err == nil {
		t.Fatalf("expected SSRF block error for loopback target")
	}
	if !errors.Is(err, ErrPrivateTargetBlocked) {
		t.Fatalf("got error %v, want wrapped ErrPrivateTargetBlocked", err)
	}
}

func TestAuditor_InsecureVsHardenedTLS(t *testing.T) {
	insecureSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Powered-By", "Express")
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		http.SetCookie(w, &http.Cookie{Name: "session_id", Value: "abc"})
		w.WriteHeader(http.StatusOK)
	}))
	defer insecureSrv.Close()

	auditor := &Auditor{
		AllowPrivate: true,
		TLSConfig:    &tls.Config{RootCAs: insecureSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs},
	}
	findings, err := auditor.Audit(context.Background(), insecureSrv.URL, nil)
	if err != nil {
		t.Fatalf("Audit(insecure) error = %v", err)
	}

	rules := make(map[string]sqlc.Severity, len(findings))
	for _, f := range findings {
		rules[f.RuleID] = f.Severity
	}
	expected := []string{
		"posture.headers.missing-hsts",
		"posture.headers.missing-csp",
		"posture.headers.missing-x-content-type-options",
		"posture.headers.missing-clickjacking-protection",
		"posture.headers.missing-referrer-policy",
		"posture.cookies.missing-secure.session_id",
		"posture.cookies.missing-httponly.session_id",
		"posture.cors.arbitrary-origin-credentials",
		"posture.headers.x-powered-by",
		"posture.headers.server-version",
	}
	for _, r := range expected {
		if _, ok := rules[r]; !ok {
			t.Errorf("expected finding rule %q in %v", r, rules)
		}
	}
	if rules["posture.cors.arbitrary-origin-credentials"] != sqlc.SeverityHigh {
		t.Errorf("CORS reflection severity = %q, want high", rules["posture.cors.arbitrary-origin-credentials"])
	}

	hardenedSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		http.SetCookie(w, &http.Cookie{
			Name:     "session_id",
			Value:    "abc",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer hardenedSrv.Close()

	hardenedAuditor := &Auditor{
		AllowPrivate: true,
		TLSConfig:    &tls.Config{RootCAs: hardenedSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs},
	}
	hardenedFindings, err := hardenedAuditor.Audit(context.Background(), hardenedSrv.URL, nil)
	if err != nil {
		t.Fatalf("Audit(hardened) error = %v", err)
	}
	if len(hardenedFindings) != 0 {
		t.Fatalf("expected 0 findings on hardened server, got %d: %+v", len(hardenedFindings), hardenedFindings)
	}
}

func TestAuditor_ExpiringCertificate(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(5 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	srv.StartTLS()
	defer srv.Close()

	auditor := &Auditor{
		AllowPrivate: true,
		TLSConfig:    &tls.Config{RootCAs: pool},
		Now:          func() time.Time { return now },
	}
	findings, err := auditor.Audit(context.Background(), srv.URL, nil)
	if err != nil {
		t.Fatalf("Audit() error = %v", err)
	}
	found := false
	for _, f := range findings {
		if f.RuleID == "posture.tls.cert-expiring-soon" && f.Severity == sqlc.SeverityHigh {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected posture.tls.cert-expiring-soon high finding, got %+v", findings)
	}
}

type stubDNS map[string][]string

func (s stubDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if recs, ok := s[name]; ok {
		return recs, nil
	}
	return nil, errors.New("not found")
}

func TestVerifier_DNSTXTAndWellKnown(t *testing.T) {
	v := &Verifier{
		DNS: stubDNS{
			"_warden-verify.staging.example.com": {"warden-verify=tok123"},
		},
	}
	if err := v.Verify(context.Background(), "https://staging.example.com/api", "tok123", sqlc.TargetVerificationMethodDnsTxt); err != nil {
		t.Fatalf("DNS TXT verify failed: %v", err)
	}
	if err := v.Verify(context.Background(), "https://staging.example.com/api", "wrong", sqlc.TargetVerificationMethodDnsTxt); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed for wrong token, got %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == WellKnownPath {
			_, _ = w.Write([]byte("warden-verify=wk456\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	wkVerifier := &Verifier{AllowPrivate: true}
	if err := wkVerifier.Verify(context.Background(), ts.URL, "wk456", sqlc.TargetVerificationMethodWellKnown); err != nil {
		t.Fatalf("well-known verify failed: %v", err)
	}
}
