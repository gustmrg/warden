// Package secretscan defines the sanitized report that CI jobs send to
// Warden after running a secret scanner. The secret value never appears in
// it: each finding carries only an HMAC-SHA256 fingerprint computed in CI
// with the organization's fingerprint key.
package secretscan

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	ScannerGitleaks   = "gitleaks"
	ScannerTrufflehog = "trufflehog"

	MaxFindings = 5000

	keyPrefix = "wsk_"
	keyBytes  = 32
)

type Report struct {
	Scanner    string    `json:"scanner"`
	KeyVersion int32     `json:"keyVersion"`
	Branch     string    `json:"branch,omitempty"`
	Commit     string    `json:"commit,omitempty"`
	Findings   []Finding `json:"findings"`
}

type Finding struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"ruleId"`
	Description string `json:"description,omitempty"`
	File        string `json:"file"`
	Line        int32  `json:"line,omitempty"`
	Commit      string `json:"commit"`
	// Verified is nil when the scanner cannot check whether the credential is live (Gitleaks).
	Verified *bool `json:"verified"`
}

var fingerprintRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func ValidFingerprint(v string) bool {
	return fingerprintRe.MatchString(v)
}

func (r Report) Validate() error {
	if r.Scanner != ScannerGitleaks && r.Scanner != ScannerTrufflehog {
		return fmt.Errorf("scanner inválido: use %q ou %q", ScannerGitleaks, ScannerTrufflehog)
	}
	if r.KeyVersion < 1 {
		return errors.New("keyVersion inválida")
	}
	if len(r.Branch) > 255 || len(r.Commit) > 64 {
		return errors.New("branch ou commit excede o tamanho máximo")
	}
	if len(r.Findings) > MaxFindings {
		return fmt.Errorf("relatório excede o limite de %d achados", MaxFindings)
	}
	for i, f := range r.Findings {
		if err := f.validate(); err != nil {
			return fmt.Errorf("findings[%d]: %w", i, err)
		}
	}
	return nil
}

func (f Finding) validate() error {
	switch {
	case !ValidFingerprint(f.Fingerprint):
		return errors.New("fingerprint deve ser um HMAC-SHA256 em hexadecimal minúsculo (64 caracteres)")
	case strings.TrimSpace(f.RuleID) == "" || len(f.RuleID) > 200:
		return errors.New("ruleId obrigatório (até 200 caracteres)")
	case len(f.Description) > 500:
		return errors.New("description excede 500 caracteres")
	case strings.TrimSpace(f.File) == "" || len(f.File) > 1024:
		return errors.New("file obrigatório (até 1024 caracteres)")
	case f.Line < 0:
		return errors.New("line inválida")
	case strings.TrimSpace(f.Commit) == "" || len(f.Commit) > 64:
		return errors.New("commit obrigatório (até 64 caracteres)")
	}
	return nil
}

// NewKey generates an organization fingerprint key in the format
// wsk_<version>_<base64url>. Embedding the version lets the CI report which
// key produced its fingerprints without extra configuration.
func NewKey(version int32) (string, error) {
	buf := make([]byte, keyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s%d_%s", keyPrefix, version, base64.RawURLEncoding.EncodeToString(buf)), nil
}

// ParseKey returns the version and the raw HMAC key bytes of a key created by NewKey.
func ParseKey(key string) (int32, []byte, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(key), keyPrefix)
	if !ok {
		return 0, nil, errors.New("chave de fingerprint inválida")
	}
	rawVersion, encoded, ok := strings.Cut(rest, "_")
	if !ok {
		return 0, nil, errors.New("chave de fingerprint inválida")
	}
	version, err := strconv.ParseInt(rawVersion, 10, 32)
	if err != nil || version < 1 {
		return 0, nil, errors.New("chave de fingerprint inválida")
	}
	secret, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(secret) != keyBytes {
		return 0, nil, errors.New("chave de fingerprint inválida")
	}
	return int32(version), secret, nil
}

// MatchPath reports whether a repository path matches a glob exception.
// "*" and "?" stay within one path segment; "**" crosses segments, so
// "**/testdata/**" matches testdata directories at any depth.
func MatchPath(pattern, path string) bool {
	re, err := globRegexp(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(strings.TrimPrefix(path, "./"))
}

func globRegexp(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch {
		case c == '*' && i+1 < len(pattern) && pattern[i+1] == '*':
			i++
			if i+1 < len(pattern) && pattern[i+1] == '/' {
				i++
				b.WriteString("(?:.*/)?")
			} else {
				b.WriteString(".*")
			}
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}
