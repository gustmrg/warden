package safenet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"warden/api/internal/safenet/safenettest"
)

func TestHostAllowlist(t *testing.T) {
	al, err := ParseHostAllowlist([]string{"GitLab.Internal.Corp.", "*.corp.local", "10.0.5.12"})
	if err != nil {
		t.Fatalf("ParseHostAllowlist failed: %v", err)
	}

	cases := []struct {
		host string
		want bool
	}{
		{"gitlab.internal.corp", true},
		{"GITLAB.INTERNAL.CORP.", true},
		{"jira.corp.local", true},
		{"sub.jira.corp.local", true},
		{"corp.local", false},
		{"10.0.5.12", true},
		{"10.0.5.13", false},
		{"evilcorp.local", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := al.Matches(tc.host); got != tc.want {
			t.Errorf("Matches(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}

	badEntries := []string{
		"",
		"https://gitlab.internal",
		"gitlab.internal:8443",
		"gitlab.internal/path",
		"*",
		"*.",
		"foo.*.corp",
	}
	for _, raw := range badEntries {
		if _, err := ParseHostAllowlist([]string{raw}); err == nil {
			t.Errorf("expected error for malformed allowlist entry %q", raw)
		}
	}
}

func TestValidateIntegrationURL(t *testing.T) {
	al, err := ParseHostAllowlist([]string{"10.0.5.12"})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		raw     string
		wantErr error
	}{
		{"https://acme.atlassian.net", nil},
		{"https://api.linear.app/graphql", nil},
		{"https://10.0.5.12/api/v4", nil},
		{"http://acme.atlassian.net", ErrHTTPSRequired},
		{"https://user:pass@acme.atlassian.net", ErrInvalidTargetURL},
		{"https://127.0.0.1/api/v4", ErrPrivateTargetBlocked},
		{"https://10.0.5.13/api/v4", ErrPrivateTargetBlocked},
		{"not-a-url", ErrInvalidTargetURL},
	}
	for _, tc := range cases {
		_, err := ValidateIntegrationURL(tc.raw, al)
		if tc.wantErr == nil {
			if err != nil {
				t.Errorf("ValidateIntegrationURL(%q) unexpected error: %v", tc.raw, err)
			}
			continue
		}
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("ValidateIntegrationURL(%q) error = %v, want %v", tc.raw, err, tc.wantErr)
		}
	}
}

func TestTransportSSRFAllowlistAndTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Build a trusted cert pool from the test server's self-signed cert.
	trustedPool := x509.NewCertPool()
	trustedPool.AddCert(srv.Certificate())

	loopbackResolver := safenettest.Resolver(netip.MustParseAddr("127.0.0.1"))

	// Replace 127.0.0.1 in srv.URL with a hostname so we test DNS lookup + host allowlist.
	serverAddr := srv.Listener.Addr().String()
	_, port, _ := splitHostPortMust(t, serverAddr)
	internalURL := "https://gitlab.internal.corp:" + port

	t.Run("blocks private IP when host is not allowlisted", func(t *testing.T) {
		client := NewHTTPClient(TransportOptions{
			TLSConfig: &tls.Config{RootCAs: trustedPool, ServerName: "example.com"},
			Resolver:  loopbackResolver,
		}, false)
		_, err := client.Get(internalURL)
		if !errors.Is(err, ErrPrivateTargetBlocked) {
			t.Fatalf("expected ErrPrivateTargetBlocked, got %v", err)
		}
	})

	t.Run("allows explicitly allowlisted host with trusted TLS cert", func(t *testing.T) {
		al, err := ParseHostAllowlist([]string{"*.internal.corp"})
		if err != nil {
			t.Fatal(err)
		}
		// httptest.NewTLSServer issues a cert valid for 127.0.0.1 and example.com.
		client := NewHTTPClient(TransportOptions{
			AllowedHosts: al,
			TLSConfig:    &tls.Config{RootCAs: trustedPool, ServerName: "example.com"},
			Resolver:     loopbackResolver,
		}, false)
		resp, err := client.Get(internalURL)
		if err != nil {
			t.Fatalf("expected allowlisted host to succeed, got %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	})

	t.Run("rejects untrusted TLS certificate even when host is allowlisted", func(t *testing.T) {
		al, err := ParseHostAllowlist([]string{"*.internal.corp"})
		if err != nil {
			t.Fatal(err)
		}
		emptyPool := x509.NewCertPool()
		client := NewHTTPClient(TransportOptions{
			AllowedHosts: al,
			TLSConfig:    &tls.Config{RootCAs: emptyPool, ServerName: "example.com"},
			Resolver:     loopbackResolver,
		}, false)
		_, err = client.Get(internalURL)
		if err == nil {
			t.Fatal("expected TLS verification error for untrusted certificate")
		}
		if errors.Is(err, ErrPrivateTargetBlocked) {
			t.Fatalf("expected TLS error, got SSRF error: %v", err)
		}
	})
}

func TestTransportFallsBackFromDeadAddress(t *testing.T) {
	live, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	_, port, _ := net.SplitHostPort(live.Addr().String())

	// ::1 sorts before 127.0.0.1, so the dead address is the one tried first.
	dead, err := net.Listen("tcp6", net.JoinHostPort("::1", port))
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer dead.Close()
	stopAccepting(t, dead.(*net.TCPListener))

	transport := NewTransport(TransportOptions{
		AllowPrivate: true,
		Resolver:     safenettest.Resolver(netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")),
	})
	start := time.Now()
	conn, err := transport.DialContext(context.Background(), "tcp", "dual-stack.test:"+port)
	if err != nil {
		t.Fatalf("dial failed after %s: %v", time.Since(start), err)
	}
	defer conn.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("fallback took %s, want under 2s", elapsed)
	}
	if got := conn.RemoteAddr().String(); got != live.Addr().String() {
		t.Errorf("connected to %s, want %s", got, live.Addr())
	}
}

// stopAccepting fills the listener's backlog so the kernel drops further connection attempts,
// which is how an unreachable address looks to a dialer.
func stopAccepting(t *testing.T, ln *net.TCPListener) {
	t.Helper()
	raw, err := ln.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var listenErr error
	if err := raw.Control(func(fd uintptr) { listenErr = syscall.Listen(int(fd), 1) }); err != nil || listenErr != nil {
		t.Fatalf("shrink backlog: %v, %v", err, listenErr)
	}
	for range 16 {
		conn, err := net.DialTimeout("tcp", ln.Addr().String(), 100*time.Millisecond)
		if err != nil {
			return
		}
		t.Cleanup(func() { conn.Close() })
	}
	t.Fatal("listener still accepts connections with a full backlog")
}

func TestLoadRootCAs(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	dir := t.TempDir()
	validPEM := filepath.Join(dir, "ca.pem")
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(validPEM, pemData, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadRootCAs(validPEM); err != nil {
		t.Fatalf("LoadRootCAs(valid) failed: %v", err)
	}
	if _, err := LoadRootCAs(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("expected error for missing CA file")
	}

	badPEM := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not-a-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRootCAs(badPEM); err == nil {
		t.Fatal("expected error for invalid PEM content")
	}
}

func splitHostPortMust(t *testing.T, addr string) (string, string, error) {
	t.Helper()
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[:i], addr[i+1:], nil
		}
	}
	t.Fatalf("invalid host:port %q", addr)
	return "", "", nil
}
