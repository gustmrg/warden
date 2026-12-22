package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"

	"warden/api/internal/safenet"
)

type Config struct {
	Port                            int
	Host                            string
	DatabaseURL                     string
	ScanIntervalHours               float64
	NVDAPIKey                       string
	EncryptionKey                   []byte
	PublicWebURL                    string
	GitHubToken                     string
	WorkerToken                     string
	WebDistDir                      string
	GoogleClientID                  string
	GoogleClientSecret              string
	AuthCallbackURL                 string
	BootstrapAdminEmail             string
	AuthAllowedDomains              []string
	SessionTTLHours                 int
	AuthDevLogin                    bool
	SecurityScanAllowPrivateTargets bool
	IntegrationAllowedHosts         []string
	IntegrationCACertFile           string
}

func Load() (Config, error) {
	// Load a local .env when present (ignored when missing, as in production via Docker).
	_ = godotenv.Load()

	cfg := Config{
		Port:              3001,
		Host:              "0.0.0.0",
		DatabaseURL:       "postgresql://warden:warden@localhost:5432/warden",
		ScanIntervalHours: 12,
		SessionTTLHours:   168,
	}

	if v, ok := os.LookupEnv("PORT"); ok {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return Config{}, fmt.Errorf("invalid PORT: %q", v)
		}
		cfg.Port = p
	}

	if v, ok := os.LookupEnv("HOST"); ok {
		cfg.Host = v
	}

	if v, ok := os.LookupEnv("DATABASE_URL"); ok {
		if strings.TrimSpace(v) == "" {
			return Config{}, fmt.Errorf("DATABASE_URL must not be empty")
		}
		cfg.DatabaseURL = v
	}

	if v, ok := os.LookupEnv("SCAN_INTERVAL_HOURS"); ok {
		h, err := strconv.ParseFloat(v, 64)
		if err != nil || h < 0 {
			return Config{}, fmt.Errorf("invalid SCAN_INTERVAL_HOURS: %q", v)
		}
		cfg.ScanIntervalHours = h
	}

	if v, ok := os.LookupEnv("NVD_API_KEY"); ok {
		if v == "" {
			return Config{}, fmt.Errorf("NVD_API_KEY is set but empty; comment the variable out instead of leaving it empty")
		}
		cfg.NVDAPIKey = v
	}

	if v, ok := os.LookupEnv("ENCRYPTION_KEY"); ok {
		key, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(key) != 32 {
			return Config{}, fmt.Errorf("ENCRYPTION_KEY must be 32 bytes in base64")
		}
		cfg.EncryptionKey = key
	}

	if v, ok := os.LookupEnv("PUBLIC_WEB_URL"); ok {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Config{}, fmt.Errorf("invalid PUBLIC_WEB_URL: %q", v)
		}
		cfg.PublicWebURL = strings.TrimRight(v, "/")
	}

	if v, ok := os.LookupEnv("GITHUB_TOKEN"); ok {
		if v == "" {
			return Config{}, fmt.Errorf("GITHUB_TOKEN is set but empty; comment the variable out instead of leaving it empty")
		}
		cfg.GitHubToken = v
	}

	if v, ok := os.LookupEnv("WARDEN_WORKER_TOKEN"); ok {
		if strings.TrimSpace(v) == "" {
			return Config{}, fmt.Errorf("WARDEN_WORKER_TOKEN is set but empty; comment it out instead of leaving it blank")
		}
		cfg.WorkerToken = strings.TrimSpace(v)
	}

	if v, ok := os.LookupEnv("WEB_DIST_DIR"); ok {
		if v == "" {
			return Config{}, fmt.Errorf("WEB_DIST_DIR is set but empty")
		}
		cfg.WebDistDir = v
	}

	if v, ok := os.LookupEnv("GOOGLE_CLIENT_ID"); ok {
		cfg.GoogleClientID = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("GOOGLE_CLIENT_SECRET"); ok {
		cfg.GoogleClientSecret = strings.TrimSpace(v)
	}
	if (cfg.GoogleClientID == "") != (cfg.GoogleClientSecret == "") {
		return Config{}, fmt.Errorf("GOOGLE_CLIENT_ID e GOOGLE_CLIENT_SECRET devem ser definidos juntos")
	}

	if v, ok := os.LookupEnv("AUTH_CALLBACK_URL"); ok && strings.TrimSpace(v) != "" {
		u, err := url.Parse(strings.TrimSpace(v))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Config{}, fmt.Errorf("invalid AUTH_CALLBACK_URL: %q", v)
		}
		cfg.AuthCallbackURL = strings.TrimSpace(v)
	}

	if v, ok := os.LookupEnv("BOOTSTRAP_ADMIN_EMAIL"); ok {
		cfg.BootstrapAdminEmail = strings.ToLower(strings.TrimSpace(v))
	}

	if v, ok := os.LookupEnv("AUTH_ALLOWED_DOMAINS"); ok {
		for _, part := range strings.Split(v, ",") {
			d := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(part, "@")))
			if d != "" {
				cfg.AuthAllowedDomains = append(cfg.AuthAllowedDomains, d)
			}
		}
	}

	if v, ok := os.LookupEnv("SESSION_TTL_HOURS"); ok {
		h, err := strconv.Atoi(v)
		if err != nil || h < 1 || h > 24*365 {
			return Config{}, fmt.Errorf("invalid SESSION_TTL_HOURS: %q", v)
		}
		cfg.SessionTTLHours = h
	}

	if v, ok := os.LookupEnv("AUTH_DEV_LOGIN"); ok && strings.TrimSpace(v) != "" {
		enabled, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return Config{}, fmt.Errorf("invalid AUTH_DEV_LOGIN: %q (use true or false)", v)
		}
		cfg.AuthDevLogin = enabled
	}
	if cfg.AuthDevLogin && cfg.PublicWebURL != "" && !isLoopbackURL(cfg.PublicWebURL) {
		return Config{}, fmt.Errorf("AUTH_DEV_LOGIN only works when PUBLIC_WEB_URL is a localhost address (got %q); use Google SSO for shared deployments", cfg.PublicWebURL)
	}

	if v, ok := os.LookupEnv("SECURITY_SCAN_ALLOW_PRIVATE_TARGETS"); ok && strings.TrimSpace(v) != "" {
		enabled, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return Config{}, fmt.Errorf("invalid SECURITY_SCAN_ALLOW_PRIVATE_TARGETS: %q (use true or false)", v)
		}
		cfg.SecurityScanAllowPrivateTargets = enabled
	}

	if v, ok := os.LookupEnv("INTEGRATION_ALLOWED_HOSTS"); ok && strings.TrimSpace(v) != "" {
		for _, part := range strings.Split(v, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			norm, err := safenet.ValidateAllowlistEntry(trimmed)
			if err != nil {
				return Config{}, fmt.Errorf("invalid INTEGRATION_ALLOWED_HOSTS: %w", err)
			}
			cfg.IntegrationAllowedHosts = append(cfg.IntegrationAllowedHosts, norm)
		}
	}

	if v, ok := os.LookupEnv("INTEGRATION_CA_CERT_FILE"); ok {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return Config{}, fmt.Errorf("INTEGRATION_CA_CERT_FILE is set but empty; comment the variable out instead of leaving it empty")
		}
		cfg.IntegrationCACertFile = trimmed
	}

	return cfg, nil
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
