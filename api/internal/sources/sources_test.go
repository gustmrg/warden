package sources

import "testing"

func TestCalculateCVSSv3Score(t *testing.T) {
	score := CalculateCVSSv3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
	if score == nil || *score != 10.0 {
		t.Fatalf("expected 10.0, got %v", score)
	}
	if got := SeverityFromScore(score); got != SeverityCritical {
		t.Fatalf("expected critical, got %q", got)
	}
}

func TestResolveCanonicalID(t *testing.T) {
	res := ResolveCanonicalID("GHSA-jfh8-c2jp-5v3q", []string{"CVE-2021-44228", "PYSEC-2021-1"})
	if res.CanonicalID != "CVE-2021-44228" {
		t.Fatalf("got %q, want CVE-2021-44228", res.CanonicalID)
	}
	if len(res.CVEs) != 1 || res.CVEs[0] != "CVE-2021-44228" {
		t.Fatalf("unexpected CVEs: %v", res.CVEs)
	}
}

func TestExtractFixedVersionMultiBranch(t *testing.T) {
	intro1 := "0.28.0"
	intro2 := "1.15.1"
	var vuln OSVVulnDetail
	vuln.ID = "GHSA-x97p-jq2g-jp4f"
	vuln.Modified = "2026-09-01T00:00:00Z"
	vuln.Affected = []struct {
		Package *struct {
			Ecosystem string `json:"ecosystem,omitempty"`
			Name      string `json:"name,omitempty"`
			PURL      string `json:"purl,omitempty"`
		} `json:"package,omitempty"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   *string `json:"introduced,omitempty"`
				Fixed        string  `json:"fixed,omitempty"`
				LastAffected string  `json:"last_affected,omitempty"`
			} `json:"events,omitempty"`
		} `json:"ranges,omitempty"`
	}{
		{
			Package: &struct {
				Ecosystem string `json:"ecosystem,omitempty"`
				Name      string `json:"name,omitempty"`
				PURL      string `json:"purl,omitempty"`
			}{Ecosystem: "npm", Name: "axios"},
			Ranges: []struct {
				Type   string `json:"type"`
				Events []struct {
					Introduced   *string `json:"introduced,omitempty"`
					Fixed        string  `json:"fixed,omitempty"`
					LastAffected string  `json:"last_affected,omitempty"`
				} `json:"events,omitempty"`
			}{{
				Type: "SEMVER",
				Events: []struct {
					Introduced   *string `json:"introduced,omitempty"`
					Fixed        string  `json:"fixed,omitempty"`
					LastAffected string  `json:"last_affected,omitempty"`
				}{
					{Introduced: &intro1},
					{Fixed: "0.34.0"},
				},
			}},
		},
		{
			Package: &struct {
				Ecosystem string `json:"ecosystem,omitempty"`
				Name      string `json:"name,omitempty"`
				PURL      string `json:"purl,omitempty"`
			}{Ecosystem: "npm", Name: "axios"},
			Ranges: []struct {
				Type   string `json:"type"`
				Events []struct {
					Introduced   *string `json:"introduced,omitempty"`
					Fixed        string  `json:"fixed,omitempty"`
					LastAffected string  `json:"last_affected,omitempty"`
				} `json:"events,omitempty"`
			}{{
				Type: "SEMVER",
				Events: []struct {
					Introduced   *string `json:"introduced,omitempty"`
					Fixed        string  `json:"fixed,omitempty"`
					LastAffected string  `json:"last_affected,omitempty"`
				}{
					{Introduced: &intro2},
					{Fixed: "1.20.0"},
				},
			}},
		},
	}

	got1 := ExtractFixedVersion(vuln, "npm", "axios", "1.18.1")
	if got1 == nil || *got1 != "1.20.0" {
		t.Fatalf("expected 1.20.0, got %v", got1)
	}
	got2 := ExtractFixedVersion(vuln, "npm", "axios", "0.30.0")
	if got2 == nil || *got2 != "0.34.0" {
		t.Fatalf("expected 0.34.0, got %v", got2)
	}
}
