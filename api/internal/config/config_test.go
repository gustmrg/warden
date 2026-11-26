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
