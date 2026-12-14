package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"warden/api/internal/store/sqlc"
)

const (
	maxTitleLen       = 300
	maxDescriptionLen = 4000
	maxEvidenceLen    = 512
	maxRemediationLen = 2000
)

var (
	cweRegex   = regexp.MustCompile(`(?i)\bCWE[-_ ]?(\d+)\b`)
	owaspRegex = regexp.MustCompile(`(?i)\b(?:OWASP[-_ ]?)?(A\d{2}:\d{4}|API\d{1,2}:\d{4})\b`)
)

// ParsedRun is a normalized tool execution extracted from a SARIF document.
type ParsedRun struct {
	ToolName    string
	ToolVersion string
	Findings    []Finding
}

// Finding is a normalized security finding extracted from a SARIF result.
type Finding struct {
	Category         sqlc.SecurityFindingCategory
	Fingerprint      string
	RuleID           string
	Title            string
	Description      string
	Severity         sqlc.Severity
	CWEID            *string
	OWASPCategory    *string
	Location         string
	Method           *string
	EvidenceRedacted *string
	Remediation      *string
}

type sarifDocument struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver     sarifToolComponent   `json:"driver"`
	Extensions []sarifToolComponent `json:"extensions"`
}

type sarifToolComponent struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	SemanticVersion string      `json:"semanticVersion"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string           `json:"id"`
	Name                 string           `json:"name"`
	ShortDescription     *sarifMessage    `json:"shortDescription"`
	FullDescription      *sarifMessage    `json:"fullDescription"`
	Help                 *sarifMessage    `json:"help"`
	DefaultConfiguration *sarifRuleConfig `json:"defaultConfiguration"`
	Properties           map[string]any   `json:"properties"`
	Relationships        []sarifRelation  `json:"relationships"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifRelation struct {
	Target *sarifRef `json:"target"`
}

type sarifRef struct {
	ID string `json:"id"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Kind                string            `json:"kind"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	WebRequest          *sarifWebRequest  `json:"webRequest"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Fingerprints        map[string]string `json:"fingerprints"`
	Suppressions        []json.RawMessage `json:"suppressions"`
	Taxa                []sarifRef        `json:"taxa"`
	Properties          map[string]any    `json:"properties"`
}

type sarifMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation *sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int           `json:"startLine"`
	Snippet   *sarifMessage `json:"snippet"`
}

type sarifLogicalLocation struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Name               string `json:"name"`
}

type sarifWebRequest struct {
	Method string `json:"method"`
	Target string `json:"target"`
}

// Parse parses a SARIF 2.1.0 JSON document into normalized runs and findings.
// If categoryOverride is non-empty, every extracted finding uses that category.
func Parse(data []byte, categoryOverride sqlc.SecurityFindingCategory) ([]ParsedRun, error) {
	var doc sarifDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid SARIF JSON: %w", err)
	}
	version := strings.TrimSpace(doc.Version)
	if !strings.HasPrefix(version, "2.") {
		return nil, fmt.Errorf("unsupported SARIF version %q (expected 2.1.0)", version)
	}
	if len(doc.Runs) == 0 {
		return nil, errors.New("SARIF document contains no runs")
	}

	runs := make([]ParsedRun, 0, len(doc.Runs))
	for _, run := range doc.Runs {
		toolName := strings.TrimSpace(run.Tool.Driver.Name)
		if toolName == "" {
			toolName = "unknown"
		}
		toolVersion := strings.TrimSpace(run.Tool.Driver.SemanticVersion)
		if toolVersion == "" {
			toolVersion = strings.TrimSpace(run.Tool.Driver.Version)
		}

		rules := make(map[string]sarifRule, len(run.Tool.Driver.Rules))
		for _, rule := range run.Tool.Driver.Rules {
			if rule.ID != "" {
				rules[rule.ID] = rule
			}
		}
		for _, ext := range run.Tool.Extensions {
			for _, rule := range ext.Rules {
				if rule.ID != "" {
					if _, exists := rules[rule.ID]; !exists {
						rules[rule.ID] = rule
					}
				}
			}
		}

		byFingerprint := make(map[string]Finding, len(run.Results))
		order := make([]string, 0, len(run.Results))

		for _, res := range run.Results {
			kind := strings.ToLower(strings.TrimSpace(res.Kind))
			if kind == "pass" || kind == "notapplicable" {
				continue
			}
			if len(res.Suppressions) > 0 {
				continue
			}

			ruleID := strings.TrimSpace(res.RuleID)
			if ruleID == "" {
				ruleID = "unnamed-rule"
			}
			rule := rules[ruleID]

			location, snippet := extractLocationAndSnippet(res)
			var method *string
			if res.WebRequest != nil {
				if m := strings.ToUpper(strings.TrimSpace(res.WebRequest.Method)); m != "" {
					method = &m
				}
				if location == "" {
					location = strings.TrimSpace(res.WebRequest.Target)
				}
			}

			tags := collectTags(rule.Properties, res.Properties)
			category := categoryOverride
			if category == "" {
				category = inferCategory(toolName, ruleID, tags)
			}

			severity := resolveSeverity(res, rule)
			cwe := extractCWE(ruleID, tags, rule.Relationships, res.Taxa, rule.Properties, res.Properties)
			owasp := extractOWASP(tags, rule.Properties, res.Properties)

			title := pickTitle(rule, res, ruleID)
			description := pickDescription(rule, res)
			remediation := pickRemediation(rule)

			var evidence *string
			if snippet != "" {
				cleaned := sanitizeEvidence(snippet, category)
				if cleaned != "" {
					evidence = &cleaned
				}
			}

			fp := computeFingerprint(toolName, ruleID, location, method, res.Fingerprints, res.PartialFingerprints)

			finding := Finding{
				Category:         category,
				Fingerprint:      fp,
				RuleID:           ruleID,
				Title:            truncate(title, maxTitleLen),
				Description:      truncate(description, maxDescriptionLen),
				Severity:         severity,
				CWEID:            cwe,
				OWASPCategory:    owasp,
				Location:         location,
				Method:           method,
				EvidenceRedacted: evidence,
				Remediation:      remediation,
			}

			if existing, exists := byFingerprint[fp]; exists {
				if severityRank(finding.Severity) < severityRank(existing.Severity) {
					byFingerprint[fp] = finding
				}
				continue
			}
			byFingerprint[fp] = finding
			order = append(order, fp)
		}

		findings := make([]Finding, 0, len(order))
		for _, fp := range order {
			findings = append(findings, byFingerprint[fp])
		}

		runs = append(runs, ParsedRun{
			ToolName:    toolName,
			ToolVersion: toolVersion,
			Findings:    findings,
		})
	}

	return runs, nil
}

func extractLocationAndSnippet(res sarifResult) (string, string) {
	if len(res.Locations) == 0 {
		return "", ""
	}
	loc := res.Locations[0]
	var location, snippet string
	if loc.PhysicalLocation != nil {
		if loc.PhysicalLocation.ArtifactLocation != nil {
			location = strings.TrimSpace(loc.PhysicalLocation.ArtifactLocation.URI)
		}
		if loc.PhysicalLocation.Region != nil {
			if loc.PhysicalLocation.Region.StartLine > 0 && location != "" {
				location = fmt.Sprintf("%s:%d", location, loc.PhysicalLocation.Region.StartLine)
			}
			if loc.PhysicalLocation.Region.Snippet != nil {
				snippet = strings.TrimSpace(loc.PhysicalLocation.Region.Snippet.Text)
			}
		}
	}
	if location == "" && len(loc.LogicalLocations) > 0 {
		location = strings.TrimSpace(loc.LogicalLocations[0].FullyQualifiedName)
		if location == "" {
			location = strings.TrimSpace(loc.LogicalLocations[0].Name)
		}
	}
	return location, snippet
}

func collectTags(propMaps ...map[string]any) []string {
	var tags []string
	for _, props := range propMaps {
		if props == nil {
			continue
		}
		raw, ok := props["tags"]
		if !ok {
			continue
		}
		switch v := raw.(type) {
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					tags = append(tags, strings.TrimSpace(s))
				}
			}
		case []string:
			for _, s := range v {
				if strings.TrimSpace(s) != "" {
					tags = append(tags, strings.TrimSpace(s))
				}
			}
		}
	}
	return tags
}

func inferCategory(toolName, ruleID string, tags []string) sqlc.SecurityFindingCategory {
	toolLower := strings.ToLower(toolName)
	ruleLower := strings.ToLower(ruleID)

	for _, t := range tags {
		tl := strings.ToLower(t)
		switch {
		case strings.Contains(tl, "secret") || strings.Contains(tl, "credential"):
			return sqlc.SecurityFindingCategorySecret
		case strings.Contains(tl, "dast"):
			return sqlc.SecurityFindingCategoryDast
		case strings.Contains(tl, "misconfig") || strings.Contains(tl, "iac") || strings.Contains(tl, "dockerfile") || strings.Contains(tl, "kubernetes") || strings.Contains(tl, "terraform"):
			return sqlc.SecurityFindingCategoryMisconfig
		case strings.Contains(tl, "posture") || strings.Contains(tl, "tls") || strings.Contains(tl, "security-header"):
			return sqlc.SecurityFindingCategoryPosture
		}
	}

	switch {
	case strings.Contains(toolLower, "gitleaks") || strings.Contains(toolLower, "trufflehog") || strings.Contains(toolLower, "secret"):
		return sqlc.SecurityFindingCategorySecret
	case strings.Contains(toolLower, "zap") || strings.Contains(toolLower, "dast") || strings.Contains(toolLower, "schemathesis"):
		return sqlc.SecurityFindingCategoryDast
	case strings.Contains(toolLower, "checkov") || strings.Contains(toolLower, "tfsec") || strings.Contains(toolLower, "hadolint") || strings.Contains(toolLower, "kubescape"):
		return sqlc.SecurityFindingCategoryMisconfig
	case strings.Contains(toolLower, "trivy"):
		if strings.Contains(ruleLower, "secret") || strings.Contains(ruleLower, "token") || strings.Contains(ruleLower, "key") {
			return sqlc.SecurityFindingCategorySecret
		}
		return sqlc.SecurityFindingCategoryMisconfig
	default:
		return sqlc.SecurityFindingCategorySast
	}
}

func resolveSeverity(res sarifResult, rule sarifRule) sqlc.Severity {
	if score, ok := parseSecuritySeverity(res.Properties, rule.Properties); ok {
		switch {
		case score >= 9.0:
			return sqlc.SeverityCritical
		case score >= 7.0:
			return sqlc.SeverityHigh
		case score >= 4.0:
			return sqlc.SeverityMedium
		default:
			return sqlc.SeverityLow
		}
	}

	if explicit := parseExplicitSeverity(res.Properties, rule.Properties); explicit != "" {
		return explicit
	}

	level := strings.ToLower(strings.TrimSpace(res.Level))
	if level == "" && rule.DefaultConfiguration != nil {
		level = strings.ToLower(strings.TrimSpace(rule.DefaultConfiguration.Level))
	}
	switch level {
	case "error":
		return sqlc.SeverityHigh
	case "warning":
		return sqlc.SeverityMedium
	case "note", "none":
		return sqlc.SeverityLow
	default:
		return sqlc.SeverityMedium
	}
}

func parseSecuritySeverity(propMaps ...map[string]any) (float64, bool) {
	for _, props := range propMaps {
		if props == nil {
			continue
		}
		raw, ok := props["security-severity"]
		if !ok {
			continue
		}
		switch v := raw.(type) {
		case float64:
			return v, true
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
				return f, true
			}
		}
	}
	return 0, false
}

func parseExplicitSeverity(propMaps ...map[string]any) sqlc.Severity {
	keys := []string{"severity", "problem.severity", "risk"}
	for _, props := range propMaps {
		if props == nil {
			continue
		}
		for _, k := range keys {
			raw, ok := props[k]
			if !ok {
				continue
			}
			s, ok := raw.(string)
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "critical":
				return sqlc.SeverityCritical
			case "high", "error":
				return sqlc.SeverityHigh
			case "medium", "moderate", "warning":
				return sqlc.SeverityMedium
			case "low", "info", "informational", "note":
				return sqlc.SeverityLow
			}
		}
	}
	return ""
}

func extractCWE(ruleID string, tags []string, rels []sarifRelation, taxa []sarifRef, propMaps ...map[string]any) *string {
	candidates := make([]string, 0, len(tags)+len(rels)+len(taxa)+3)
	candidates = append(candidates, tags...)
	for _, r := range rels {
		if r.Target != nil && r.Target.ID != "" {
			candidates = append(candidates, r.Target.ID)
		}
	}
	for _, t := range taxa {
		if t.ID != "" {
			candidates = append(candidates, t.ID)
		}
	}
	for _, props := range propMaps {
		if props == nil {
			continue
		}
		for _, key := range []string{"cwe", "cweId", "cwe_id"} {
			if raw, ok := props[key]; ok {
				candidates = append(candidates, fmt.Sprint(raw))
			}
		}
	}
	candidates = append(candidates, ruleID)

	for _, c := range candidates {
		if m := cweRegex.FindStringSubmatch(c); len(m) == 2 {
			val := "CWE-" + m[1]
			return &val
		}
	}
	return nil
}

func extractOWASP(tags []string, propMaps ...map[string]any) *string {
	candidates := append([]string{}, tags...)
	for _, props := range propMaps {
		if props == nil {
			continue
		}
		for _, key := range []string{"owasp", "owasp_category", "owaspCategory"} {
			if raw, ok := props[key]; ok {
				candidates = append(candidates, fmt.Sprint(raw))
			}
		}
	}
	for _, c := range candidates {
		if m := owaspRegex.FindStringSubmatch(c); len(m) == 2 {
			val := strings.ToUpper(m[1])
			return &val
		}
	}
	return nil
}

func pickTitle(rule sarifRule, res sarifResult, ruleID string) string {
	if rule.ShortDescription != nil && strings.TrimSpace(rule.ShortDescription.Text) != "" {
		return strings.TrimSpace(rule.ShortDescription.Text)
	}
	if strings.TrimSpace(rule.Name) != "" {
		return strings.TrimSpace(rule.Name)
	}
	if strings.TrimSpace(res.Message.Text) != "" {
		firstLine := strings.SplitN(strings.TrimSpace(res.Message.Text), "\n", 2)[0]
		return strings.TrimSpace(firstLine)
	}
	return ruleID
}

func pickDescription(rule sarifRule, res sarifResult) string {
	msg := strings.TrimSpace(res.Message.Text)
	if msg == "" {
		msg = strings.TrimSpace(res.Message.Markdown)
	}
	if msg != "" {
		return msg
	}
	if rule.FullDescription != nil && strings.TrimSpace(rule.FullDescription.Text) != "" {
		return strings.TrimSpace(rule.FullDescription.Text)
	}
	return ""
}

func pickRemediation(rule sarifRule) *string {
	if rule.Help == nil {
		return nil
	}
	txt := strings.TrimSpace(rule.Help.Markdown)
	if txt == "" {
		txt = strings.TrimSpace(rule.Help.Text)
	}
	if txt == "" {
		return nil
	}
	txt = truncate(txt, maxRemediationLen)
	return &txt
}

// sanitizeEvidence redacts secret snippets so raw credentials are never stored in the database.
func sanitizeEvidence(snippet string, category sqlc.SecurityFindingCategory) string {
	cleaned := strings.TrimSpace(snippet)
	if cleaned == "" {
		return ""
	}
	if category == sqlc.SecurityFindingCategorySecret {
		return "[redacted secret match]"
	}
	return truncate(cleaned, maxEvidenceLen)
}

func computeFingerprint(toolName, ruleID, location string, method *string, fingerprints, partial map[string]string) string {
	m := ""
	if method != nil {
		m = *method
	}
	if key := firstStableFingerprint(fingerprints); key != "" {
		return sha256Hex(strings.ToLower(toolName) + "|" + ruleID + "|fp|" + key)
	}
	if key := firstStableFingerprint(partial); key != "" {
		return sha256Hex(strings.ToLower(toolName) + "|" + ruleID + "|pfp|" + key)
	}
	return sha256Hex(strings.ToLower(toolName) + "|" + ruleID + "|" + location + "|" + m)
}

func firstStableFingerprint(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	if v := strings.TrimSpace(m["primaryLocationLineHash"]); v != "" {
		return "primaryLocationLineHash:" + v
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if v := strings.TrimSpace(m[k]); v != "" {
			return k + ":" + v
		}
	}
	return ""
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-1]) + "…"
}

func severityRank(s sqlc.Severity) int {
	switch s {
	case sqlc.SeverityCritical:
		return 1
	case sqlc.SeverityHigh:
		return 2
	case sqlc.SeverityMedium:
		return 3
	case sqlc.SeverityLow:
		return 4
	default:
		return 5
	}
}
