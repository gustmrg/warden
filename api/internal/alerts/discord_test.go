package alerts

import (
	"strings"
	"testing"
	"unicode/utf8"

	"warden/api/internal/sources"
)

func strPtr(s string) *string { return &s }

func TestDiscordPayloadDescriptionLimit(t *testing.T) {
	baseFinding := AlertFinding{
		FindingID:    "1",
		CanonicalID:  "CVE-1",
		PackageName:  "pkg",
		Version:      "1",
		FixedVersion: strPtr("2"),
		Severity:     sources.SeverityCritical,
		InKEV:        true,
		IsDev:        false,
	}

	render := func(findings []AlertFinding) DiscordEmbed {
		return ToDiscordPayload(AlertMessage{
			Kind:     "new_findings",
			Project:  &AlertProject{Name: "api"},
			Findings: findings,
		}).Embeds[0]
	}

	lineLength := utf8.RuneCountInString(render([]AlertFinding{baseFinding}).Description)

	for _, overflow := range []int{0, 1} {
		first := baseFinding
		first.PackageName = "pkg" + strings.Repeat("x", 4096-2*lineLength-1+overflow)
		embed := render([]AlertFinding{first, baseFinding})

		if !strings.HasPrefix(embed.Description, "**[KEV]** CVE-1") {
			t.Fatalf("overflow=%d: unexpected prefix %q", overflow, embed.Description[:30])
		}
		wantLen := 4096
		if overflow == 1 {
			wantLen = 4096 - lineLength
		}
		if got := utf8.RuneCountInString(embed.Description); got != wantLen {
			t.Fatalf("overflow=%d: len=%d, want %d", overflow, got, wantLen)
		}
		if overflow == 1 {
			if embed.Footer == nil || embed.Footer.Text != "+1 outros no painel" {
				t.Fatalf("overflow=1: unexpected footer %+v", embed.Footer)
			}
		} else if embed.Footer != nil {
			t.Fatalf("overflow=0: expected nil footer, got %+v", embed.Footer)
		}
	}
}

func TestDiscordPayloadPreserveFirstLongLine(t *testing.T) {
	baseFinding := AlertFinding{
		FindingID:    "1",
		CanonicalID:  "CVE-1",
		PackageName:  "pkg",
		Version:      "1",
		FixedVersion: strPtr("2"),
		Severity:     sources.SeverityCritical,
		InKEV:        true,
	}
	longFinding := baseFinding
	longFinding.URL = strPtr(strings.Repeat("x", 5000))

	embed := ToDiscordPayload(AlertMessage{
		Kind:     "new_findings",
		Project:  &AlertProject{Name: "api"},
		Findings: []AlertFinding{longFinding, baseFinding},
	}).Embeds[0]

	firstLine := strings.Split(embed.Description, "\n")[0]
	if firstLine != "**[KEV]** CVE-1" {
		t.Fatalf("got %q, want %q", firstLine, "**[KEV]** CVE-1")
	}
	if embed.Footer != nil {
		t.Fatalf("expected nil footer, got %+v", embed.Footer)
	}
}

func TestDiscordPayloadMaxFifteenFindings(t *testing.T) {
	f := AlertFinding{
		FindingID:    "1",
		CanonicalID:  "CVE-1",
		PackageName:  "pkg",
		Version:      "1",
		FixedVersion: strPtr("2"),
		Severity:     sources.SeverityCritical,
		InKEV:        true,
	}
	list := make([]AlertFinding, 16)
	for i := range list {
		list[i] = f
	}

	embed := ToDiscordPayload(AlertMessage{
		Kind:     "new_findings",
		Project:  &AlertProject{Name: "api"},
		Findings: list,
	}).Embeds[0]

	if lines := len(strings.Split(embed.Description, "\n")); lines != 15 {
		t.Fatalf("got %d lines, want 15", lines)
	}
	if embed.Footer == nil || embed.Footer.Text != "+1 outros no painel" {
		t.Fatalf("unexpected footer: %+v", embed.Footer)
	}
}

func TestDiscordPayloadSecrets(t *testing.T) {
	live, inactive := true, false
	render := func(secrets []AlertSecret) DiscordEmbed {
		return ToDiscordPayload(AlertMessage{
			Kind:    "new_secrets",
			Project: &AlertProject{Name: "api"},
			Secrets: secrets,
		}).Embeds[0]
	}

	embed := render([]AlertSecret{
		{RuleID: "aws-access-key", File: "deploy.sh", Line: 8, Verified: &live},
		{RuleID: "generic-api-key", File: "src/a.ts", Verified: &inactive},
		{RuleID: "slack-token", File: strings.Repeat("d/", 100) + "conf.yml", Line: 3},
	})
	lines := strings.Split(embed.Description, "\n")
	if len(lines) != 4 || lines[0] != "**[ATIVO]** `aws-access-key` em `deploy.sh:8`" ||
		lines[1] != "**[INATIVO]** `generic-api-key` em `src/a.ts`" ||
		!strings.HasPrefix(lines[2], "**[NÃO VERIFICADO]** `slack-token` em `…") || !strings.HasSuffix(lines[2], "/conf.yml:3`") ||
		!strings.HasPrefix(lines[3], "Rotacione") {
		t.Fatalf("unexpected description:\n%s", embed.Description)
	}
	if embed.Color != colorCritical || embed.Footer != nil {
		t.Fatalf("unexpected color/footer: %x %+v", embed.Color, embed.Footer)
	}

	many := make([]AlertSecret, 17)
	for i := range many {
		many[i] = AlertSecret{RuleID: "rule", File: "f"}
	}
	embed = render(many)
	if n := len(strings.Split(embed.Description, "\n")); n != 16 {
		t.Fatalf("got %d lines, want 15 secrets + hint", n)
	}
	if embed.Color != colorHigh || embed.Footer == nil || embed.Footer.Text != "+2 outros no painel" {
		t.Fatalf("unexpected color/footer: %x %+v", embed.Color, embed.Footer)
	}
}
