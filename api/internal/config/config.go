package config

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

type Config struct {
	Port              int
	Host              string
	DatabaseURL       string
	ScanIntervalHours float64
	NVDAPIKey         string
	EncryptionKey     []byte
	PublicWebURL      string
	GitHubToken       string
	WebDistDir        string
}

func Load() (Config, error) {
	// Carrega .env local quando existir (ignora se ausente, como em produção via Docker).
	_ = godotenv.Load()

	cfg := Config{
		Port:              3001,
		Host:              "0.0.0.0",
		DatabaseURL:       "postgresql://warden:warden@localhost:5432/warden",
		ScanIntervalHours: 12,
	}

	if v, ok := os.LookupEnv("PORT"); ok {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return Config{}, fmt.Errorf("PORT inválida: %q", v)
		}
		cfg.Port = p
	}

	if v, ok := os.LookupEnv("HOST"); ok {
		cfg.Host = v
	}

	if v, ok := os.LookupEnv("DATABASE_URL"); ok {
		if strings.TrimSpace(v) == "" {
			return Config{}, fmt.Errorf("DATABASE_URL não pode ser vazia")
		}
		cfg.DatabaseURL = v
	}

	if v, ok := os.LookupEnv("SCAN_INTERVAL_HOURS"); ok {
		h, err := strconv.ParseFloat(v, 64)
		if err != nil || h < 0 {
			return Config{}, fmt.Errorf("SCAN_INTERVAL_HOURS inválida: %q", v)
		}
		cfg.ScanIntervalHours = h
	}

	if v, ok := os.LookupEnv("NVD_API_KEY"); ok {
		if v == "" {
			return Config{}, fmt.Errorf("NVD_API_KEY definida mas vazia; comente a variável em vez de deixá-la vazia")
		}
		cfg.NVDAPIKey = v
	}

	if v, ok := os.LookupEnv("ENCRYPTION_KEY"); ok {
		key, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(key) != 32 {
			return Config{}, fmt.Errorf("ENCRYPTION_KEY deve ter 32 bytes em base64")
		}
		cfg.EncryptionKey = key
	}

	if v, ok := os.LookupEnv("PUBLIC_WEB_URL"); ok {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Config{}, fmt.Errorf("PUBLIC_WEB_URL inválida: %q", v)
		}
		cfg.PublicWebURL = v
	}

	if v, ok := os.LookupEnv("GITHUB_TOKEN"); ok {
		if v == "" {
			return Config{}, fmt.Errorf("GITHUB_TOKEN definida mas vazia; comente a variável em vez de deixá-la vazia")
		}
		cfg.GitHubToken = v
	}

	if v, ok := os.LookupEnv("WEB_DIST_DIR"); ok {
		if v == "" {
			return Config{}, fmt.Errorf("WEB_DIST_DIR definida mas vazia")
		}
		cfg.WebDistDir = v
	}

	return cfg, nil
}
