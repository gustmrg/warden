package config

import (
	"os"
	"testing"
)

func TestAuthDevLogin(t *testing.T) {
	cases := []struct {
		name      string
		devLogin  string
		publicURL string
		wantOn    bool
		wantErr   bool
	}{
		{name: "unset", wantOn: false},
		{name: "enabled without public url", devLogin: "true", wantOn: true},
		{name: "enabled on localhost", devLogin: "true", publicURL: "http://localhost:3001", wantOn: true},
		{name: "enabled on loopback ip", devLogin: "1", publicURL: "http://127.0.0.1:5173", wantOn: true},
		{name: "enabled on a shared host", devLogin: "true", publicURL: "https://warden.example.com", wantErr: true},
		{name: "disabled on a shared host", devLogin: "false", publicURL: "https://warden.example.com", wantOn: false},
		{name: "invalid value", devLogin: "yes please", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AUTH_DEV_LOGIN", tc.devLogin)
			t.Setenv("PUBLIC_WEB_URL", tc.publicURL)
			if tc.publicURL == "" {
				os.Unsetenv("PUBLIC_WEB_URL")
			}

			cfg, err := Load()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got config %+v", cfg)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.AuthDevLogin != tc.wantOn {
				t.Fatalf("AuthDevLogin = %v, want %v", cfg.AuthDevLogin, tc.wantOn)
			}
		})
	}
}

func TestIntegrationNetworkConfig(t *testing.T) {
	t.Run("parses valid allowed hosts and CA file", func(t *testing.T) {
		t.Setenv("INTEGRATION_ALLOWED_HOSTS", "GitLab.Internal.Corp, *.corp.local , 10.0.5.12")
		t.Setenv("INTEGRATION_CA_CERT_FILE", "/etc/ssl/certs/corp-ca.pem")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"gitlab.internal.corp", "*.corp.local", "10.0.5.12"}
		if len(cfg.IntegrationAllowedHosts) != len(want) {
			t.Fatalf("IntegrationAllowedHosts = %v, want %v", cfg.IntegrationAllowedHosts, want)
		}
		for i := range want {
			if cfg.IntegrationAllowedHosts[i] != want[i] {
				t.Errorf("IntegrationAllowedHosts[%d] = %q, want %q", i, cfg.IntegrationAllowedHosts[i], want[i])
			}
		}
		if cfg.IntegrationCACertFile != "/etc/ssl/certs/corp-ca.pem" {
			t.Fatalf("IntegrationCACertFile = %q", cfg.IntegrationCACertFile)
		}
	})

	t.Run("rejects malformed allowed host", func(t *testing.T) {
		t.Setenv("INTEGRATION_ALLOWED_HOSTS", "https://gitlab.internal.corp")
		if _, err := Load(); err == nil {
			t.Fatal("expected error for host with scheme")
		}
	})

	t.Run("rejects empty CA cert file variable", func(t *testing.T) {
		t.Setenv("INTEGRATION_CA_CERT_FILE", "")
		if _, err := Load(); err == nil {
			t.Fatal("expected error for empty INTEGRATION_CA_CERT_FILE")
		}
	})
}
