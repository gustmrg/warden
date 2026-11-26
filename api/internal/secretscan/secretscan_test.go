package secretscan

import (
	"strings"
	"testing"
)

func validReport() Report {
	return Report{
		Scanner:    ScannerGitleaks,
		KeyVersion: 1,
		Branch:     "main",
		Findings: []Finding{{
			Fingerprint: strings.Repeat("a1", 32),
			RuleID:      "aws-access-key",
			File:        "scripts/deploy.sh",
			Line:        8,
			Commit:      "0c3e9d4",
		}},
	}
}

func TestReportValidate(t *testing.T) {
	if err := validReport().Validate(); err != nil {
		t.Fatalf("valid report rejected: %v", err)
	}

	for name, mutate := range map[string]func(*Report){
		"unknown scanner":         func(r *Report) { r.Scanner = "trivy" },
		"missing key version":     func(r *Report) { r.KeyVersion = 0 },
		"raw secret as fp":        func(r *Report) { r.Findings[0].Fingerprint = "AKIAIOSFODNN7EXAMPLE" },
		"uppercase fingerprint":   func(r *Report) { r.Findings[0].Fingerprint = strings.Repeat("A1", 32) },
		"missing rule":            func(r *Report) { r.Findings[0].RuleID = " " },
		"missing file":            func(r *Report) { r.Findings[0].File = "" },
		"missing commit":          func(r *Report) { r.Findings[0].Commit = "" },
		"negative line":           func(r *Report) { r.Findings[0].Line = -1 },
		"too many findings":       func(r *Report) { r.Findings = make([]Finding, MaxFindings+1) },
		"oversized commit header": func(r *Report) { r.Commit = strings.Repeat("a", 65) },
	} {
		r := validReport()
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestKeyRoundTrip(t *testing.T) {
	key, err := NewKey(3)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(key, "wsk_3_") {
		t.Fatalf("unexpected key format %q", key)
	}
	version, secret, err := ParseKey(key)
	if err != nil || version != 3 || len(secret) != keyBytes {
		t.Fatalf("ParseKey(%q) = %d, %d bytes, %v", key, version, len(secret), err)
	}

	other, _ := NewKey(3)
	if other == key {
		t.Fatal("two generated keys are equal")
	}

	for _, bad := range []string{"", "wsk_", "wsk_0_AAAA", "wsk_x_AAAA", "wsk_1_short", "key_1_" + key[6:]} {
		if _, _, err := ParseKey(bad); err == nil {
			t.Errorf("ParseKey(%q): expected error", bad)
		}
	}
}

func TestMatchPath(t *testing.T) {
	for _, tc := range []struct {
		pattern, path string
		want          bool
	}{
		{"**/testdata/**", "testdata/keys.env", true},
		{"**/testdata/**", "pkg/auth/testdata/keys.env", true},
		{"**/testdata/**", "pkg/testdatax/keys.env", false},
		{"*.test.ts", "handlers.test.ts", true},
		{"*.test.ts", "src/handlers.test.ts", false},
		{"src/**/*.test.ts", "src/a/b/handlers.test.ts", true},
		{"docs/example.env", "./docs/example.env", true},
		{"config/?.env", "config/a.env", true},
		{"config/?.env", "config/ab.env", false},
		{"a.(b)+", "a.(b)+", true},
	} {
		if got := MatchPath(tc.pattern, tc.path); got != tc.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}
