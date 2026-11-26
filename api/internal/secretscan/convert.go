package secretscan

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"unicode/utf8"
)

// Leak is one raw scanner result. Secret holds the plaintext value and must
// never leave the CI runner: BuildReport replaces it with a fingerprint.
type Leak struct {
	Secret      string
	RuleID      string
	Description string
	File        string
	Line        int32
	Commit      string
	Verified    *bool
}

// Fingerprint is the HMAC-SHA256 of the secret under the organization key, in lowercase hex.
func Fingerprint(key []byte, secret string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(secret))
	return hex.EncodeToString(mac.Sum(nil))
}

// ParseGitleaks reads the JSON array written by `gitleaks git --report-format json`.
func ParseGitleaks(r io.Reader) ([]Leak, error) {
	var raw []struct {
		RuleID      string
		Description string
		StartLine   int32
		Secret      string
		File        string
		Commit      string
	}
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse gitleaks report: %w", err)
	}
	leaks := make([]Leak, 0, len(raw))
	for _, item := range raw {
		leaks = append(leaks, Leak{
			Secret:      item.Secret,
			RuleID:      item.RuleID,
			Description: item.Description,
			File:        item.File,
			Line:        item.StartLine,
			Commit:      item.Commit,
		})
	}
	return leaks, nil
}

// ParseTrufflehog reads the JSON lines written by `trufflehog git --json`.
func ParseTrufflehog(r io.Reader) ([]Leak, error) {
	leaks := make([]Leak, 0)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var item struct {
			SourceMetadata struct {
				Data struct {
					Git struct {
						Commit string `json:"commit"`
						File   string `json:"file"`
						Line   int32  `json:"line"`
					} `json:"Git"`
				} `json:"Data"`
			} `json:"SourceMetadata"`
			DetectorName string
			Verified     bool
			Raw          string
		}
		if err := json.Unmarshal(line, &item); err != nil {
			return nil, fmt.Errorf("parse trufflehog result: %w", err)
		}
		// A false Verified also covers detectors that cannot verify, so only a
		// positive verification is reported.
		var verified *bool
		if item.Verified {
			verified = &item.Verified
		}
		git := item.SourceMetadata.Data.Git
		leaks = append(leaks, Leak{
			Secret:   item.Raw,
			RuleID:   item.DetectorName,
			File:     git.File,
			Line:     git.Line,
			Commit:   git.Commit,
			Verified: verified,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read trufflehog output: %w", err)
	}
	return leaks, nil
}

// BuildReport turns raw leaks into the sanitized report Warden accepts.
func BuildReport(scanner string, keyVersion int32, key []byte, branch, commit string, leaks []Leak) Report {
	findings := make([]Finding, 0, len(leaks))
	for _, l := range leaks {
		findings = append(findings, Finding{
			Fingerprint: Fingerprint(key, l.Secret),
			RuleID:      l.RuleID,
			Description: truncate(l.Description, 500),
			File:        l.File,
			Line:        l.Line,
			Commit:      l.Commit,
			Verified:    l.Verified,
		})
	}
	return Report{
		Scanner:    scanner,
		KeyVersion: keyVersion,
		Branch:     truncate(branch, 255),
		Commit:     commit,
		Findings:   findings,
	}
}

func truncate(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
