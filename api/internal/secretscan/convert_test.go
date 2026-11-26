package secretscan

import (
	"encoding/json"
	"strings"
	"testing"
)

// Fixtures are trimmed from real Gitleaks v8.30 and TruffleHog v3.100 output.
// The fake credentials are split so secret scanners don't flag this file.
var (
	fakeAWSKey    = "AKIA" + "Z3MK7Q2WJ5NRTX4P"
	fakeAWSSecret = "Wq8fJ2kL9" + "mN4pR7sT1vX3yZ6bC0dE5gH8jK2mN4p"
	fakeStripe    = "sk_" + "live_51HxQ2bK8mN4pR7sT1vX3yZ6bC0dE5gH8jK2mN4pQ9wE"

	fixtures = strings.NewReplacer("{AWS}", fakeAWSKey, "{AWS_SECRET}", fakeAWSSecret, "{STRIPE}", fakeStripe)

	gitleaksReport = fixtures.Replace(`[
 {
  "RuleID": "aws-access-token",
  "Description": "Identified a pattern that may indicate AWS credentials.",
  "StartLine": 1,
  "Match": "{AWS}",
  "Secret": "{AWS}",
  "File": "scripts/deploy.sh",
  "Commit": "740050e4a67fa671bd47e45e89029a0954bab618",
  "Author": "dev",
  "Email": "dev@example.invalid",
  "Fingerprint": "740050e4a67fa671bd47e45e89029a0954bab618:scripts/deploy.sh:aws-access-token:1"
 }
]`)

	trufflehogOutput = fixtures.Replace(`{"SourceMetadata":{"Data":{"Git":{"commit":"740050e4a67fa671bd47e45e89029a0954bab618","file":"scripts/deploy.sh","email":"dev <dev@example.invalid>","line":1}}},"DetectorName":"AWS","Verified":true,"Raw":"{AWS}","RawV2":"{AWS}:{AWS_SECRET}","ExtraData":{"account":"677285693100"}}
not json: a stray log line
{"SourceMetadata":{"Data":{"Git":{"commit":"9a869410a9290e8dc51bc678dc321b4e581b8e27","file":"app.conf","line":1}}},"DetectorName":"Stripe","Verified":false,"Raw":"{STRIPE}"}
`)
)

func TestFingerprintIsHMACSHA256(t *testing.T) {
	got := Fingerprint([]byte("key"), "The quick brown fox jumps over the lazy dog")
	if want := "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"; got != want {
		t.Fatalf("Fingerprint = %s, want %s", got, want)
	}
}

func TestBuildReportFromScanners(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))

	gl, err := ParseGitleaks(strings.NewReader(gitleaksReport))
	if err != nil || len(gl) != 1 {
		t.Fatalf("ParseGitleaks = %d leaks, %v", len(gl), err)
	}
	th, err := ParseTrufflehog(strings.NewReader(trufflehogOutput))
	if err != nil || len(th) != 2 {
		t.Fatalf("ParseTrufflehog = %d leaks, %v", len(th), err)
	}

	glReport := BuildReport(ScannerGitleaks, 1, key, "main", "", gl)
	thReport := BuildReport(ScannerTrufflehog, 1, key, "main", "", th)
	for _, r := range []Report{glReport, thReport} {
		if err := r.Validate(); err != nil {
			t.Fatalf("%s report invalid: %v", r.Scanner, err)
		}
		raw, _ := json.Marshal(r)
		for _, leaked := range []string{fakeAWSKey, fakeStripe, fakeAWSSecret, "677285693100", "example.invalid"} {
			if strings.Contains(string(raw), leaked) {
				t.Fatalf("%s report leaks %q: %s", r.Scanner, leaked, raw)
			}
		}
	}

	// The same AWS key gets the same fingerprint from both scanners
	if glReport.Findings[0].Fingerprint != thReport.Findings[0].Fingerprint {
		t.Fatal("expected matching fingerprints for the same credential")
	}
	f := thReport.Findings[0]
	if f.RuleID != "AWS" || f.File != "scripts/deploy.sh" || f.Line != 1 || f.Verified == nil || !*f.Verified {
		t.Fatalf("unexpected trufflehog finding: %+v", f)
	}
	if thReport.Findings[1].Verified != nil || glReport.Findings[0].Verified != nil {
		t.Fatal("unverified results must not be reported as inactive")
	}
}

func TestBuildReportTruncatesLongText(t *testing.T) {
	r := BuildReport(ScannerGitleaks, 1, []byte("k"), strings.Repeat("b", 300), "", []Leak{{
		Secret: "s", RuleID: "r", File: "f", Commit: "c", Description: strings.Repeat("é", 400),
	}})
	if err := r.Validate(); err != nil {
		t.Fatalf("truncated report invalid: %v", err)
	}
}
