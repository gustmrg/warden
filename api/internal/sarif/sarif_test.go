package sarif

import (
	"testing"

	"warden/api/internal/store/sqlc"
)

func TestParse_OWASPZAPAndSemgrep(t *testing.T) {
	payload := `{
		"version": "2.1.0",
		"runs": [
			{
				"tool": {
					"driver": {
						"name": "OWASP ZAP",
						"semanticVersion": "2.15.0",
						"rules": [
							{
								"id": "10038",
								"shortDescription": {"text": "Content Security Policy (CSP) Header Not Set"},
								"help": {"text": "Configure a strict Content-Security-Policy response header."},
								"properties": {
									"tags": ["CWE-693", "OWASP-A05:2021"],
									"security-severity": "5.3"
								}
							}
						]
					}
				},
				"results": [
					{
						"ruleId": "10038",
						"level": "warning",
						"message": {"text": "CSP header is missing on https://staging.example.com/"},
						"webRequest": {"method": "get", "target": "https://staging.example.com/"},
						"locations": [
							{
								"physicalLocation": {
									"artifactLocation": {"uri": "https://staging.example.com/"}
								}
							}
						]
					},
					{
						"ruleId": "10038",
						"kind": "pass",
						"message": {"text": "Ignored passing check"}
					},
					{
						"ruleId": "10038",
						"message": {"text": "Suppressed finding"},
						"suppressions": [{"kind": "inSource"}]
					}
				]
			},
			{
				"tool": {
					"driver": {
						"name": "Semgrep",
						"version": "1.90.0",
						"rules": [
							{
								"id": "go.lang.security.audit.sqli",
								"shortDescription": {"text": "SQL query built with string formatting"},
								"properties": {
									"tags": ["security", "CWE-89"],
									"security-severity": "9.1"
								}
							}
						]
					}
				},
				"results": [
					{
						"ruleId": "go.lang.security.audit.sqli",
						"level": "error",
						"message": {"text": "Use parameterized queries."},
						"partialFingerprints": {"primaryLocationLineHash": "abc123"},
						"locations": [
							{
								"physicalLocation": {
									"artifactLocation": {"uri": "api/internal/db.go"},
									"region": {"startLine": 42, "snippet": {"text": "db.Query(fmt.Sprintf(...))"}}
								}
							}
						]
					}
				]
			}
		]
	}`

	runs, err := Parse([]byte(payload), "")
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("got %d runs, want 2", len(runs))
	}

	zapRun := runs[0]
	if zapRun.ToolName != "OWASP ZAP" || zapRun.ToolVersion != "2.15.0" {
		t.Fatalf("unexpected tool metadata: %+v", zapRun)
	}
	if len(zapRun.Findings) != 1 {
		t.Fatalf("got %d ZAP findings, want 1 (pass and suppressed must be skipped)", len(zapRun.Findings))
	}
	zf := zapRun.Findings[0]
	if zf.Category != sqlc.SecurityFindingCategoryDast {
		t.Errorf("ZAP category = %q, want dast", zf.Category)
	}
	if zf.Severity != sqlc.SeverityMedium {
		t.Errorf("ZAP severity = %q, want medium", zf.Severity)
	}
	if zf.CWEID == nil || *zf.CWEID != "CWE-693" {
		t.Errorf("ZAP CWE = %v, want CWE-693", zf.CWEID)
	}
	if zf.OWASPCategory == nil || *zf.OWASPCategory != "A05:2021" {
		t.Errorf("ZAP OWASP = %v, want A05:2021", zf.OWASPCategory)
	}
	if zf.Method == nil || *zf.Method != "GET" {
		t.Errorf("ZAP method = %v, want GET", zf.Method)
	}
	if zf.Remediation == nil || *zf.Remediation == "" {
		t.Errorf("expected remediation text")
	}

	semgrepRun := runs[1]
	if len(semgrepRun.Findings) != 1 {
		t.Fatalf("got %d Semgrep findings, want 1", len(semgrepRun.Findings))
	}
	sf := semgrepRun.Findings[0]
	if sf.Category != sqlc.SecurityFindingCategorySast {
		t.Errorf("Semgrep category = %q, want sast", sf.Category)
	}
	if sf.Severity != sqlc.SeverityCritical {
		t.Errorf("Semgrep severity = %q, want critical", sf.Severity)
	}
	if sf.Location != "api/internal/db.go:42" {
		t.Errorf("Semgrep location = %q, want api/internal/db.go:42", sf.Location)
	}
	if sf.EvidenceRedacted == nil || *sf.EvidenceRedacted == "" {
		t.Errorf("expected evidence snippet for sast finding")
	}
}

func TestParse_SecretEvidenceRedactedAndCategoryOverride(t *testing.T) {
	payload := `{
		"version": "2.1.0",
		"runs": [{
			"tool": {"driver": {"name": "Gitleaks", "version": "8.18.0"}},
			"results": [{
				"ruleId": "github-pat",
				"level": "error",
				"message": {"text": "GitHub personal access token detected"},
				"locations": [{
					"physicalLocation": {
						"artifactLocation": {"uri": ".env.example"},
						"region": {"startLine": 3, "snippet": {"text": "GITHUB_TOKEN=ghp_supersecret123456"}}
					}
				}]
			}]
		}]
	}`

	runs, err := Parse([]byte(payload), "")
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	f := runs[0].Findings[0]
	if f.Category != sqlc.SecurityFindingCategorySecret {
		t.Fatalf("category = %q, want secret", f.Category)
	}
	if f.EvidenceRedacted == nil || *f.EvidenceRedacted != "[redacted secret match]" {
		t.Fatalf("expected secret snippet to be redacted, got %v", f.EvidenceRedacted)
	}

	overrideRuns, err := Parse([]byte(payload), sqlc.SecurityFindingCategoryMisconfig)
	if err != nil {
		t.Fatalf("Parse() with override error = %v", err)
	}
	if overrideRuns[0].Findings[0].Category != sqlc.SecurityFindingCategoryMisconfig {
		t.Fatalf("override category = %q, want misconfig", overrideRuns[0].Findings[0].Category)
	}
}

func TestParse_DeduplicatesWithinRunKeepingHighestSeverity(t *testing.T) {
	payload := `{
		"version": "2.1.0",
		"runs": [{
			"tool": {"driver": {"name": "Trivy"}},
			"results": [
				{
					"ruleId": "DS002",
					"level": "warning",
					"message": {"text": "Root user"},
					"locations": [{"physicalLocation": {"artifactLocation": {"uri": "Dockerfile"}}}]
				},
				{
					"ruleId": "DS002",
					"level": "error",
					"message": {"text": "Root user"},
					"locations": [{"physicalLocation": {"artifactLocation": {"uri": "Dockerfile"}}}]
				}
			]
		}]
	}`

	runs, err := Parse([]byte(payload), "")
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(runs[0].Findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(runs[0].Findings))
	}
	if runs[0].Findings[0].Severity != sqlc.SeverityHigh {
		t.Fatalf("severity = %q, want high", runs[0].Findings[0].Severity)
	}
	if runs[0].Findings[0].Category != sqlc.SecurityFindingCategoryMisconfig {
		t.Fatalf("category = %q, want misconfig", runs[0].Findings[0].Category)
	}
}

func TestParse_Errors(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"invalid json", `{not json`},
		{"unsupported version", `{"version":"1.0.0","runs":[{}]}`},
		{"empty runs", `{"version":"2.1.0","runs":[]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.body), ""); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
