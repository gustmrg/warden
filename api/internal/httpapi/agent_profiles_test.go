package httpapi

import (
	"testing"

	"warden/api/internal/store/sqlc"
)

func TestParseAgentPresetAndDefaultBinary(t *testing.T) {
	cases := []struct {
		raw        string
		wantPreset sqlc.AgentPreset
		wantBinary string
	}{
		{"claude", sqlc.AgentPresetClaude, "claude"},
		{"codex", sqlc.AgentPresetCodex, "codex"},
		{"opencode", sqlc.AgentPresetOpencode, "opencode"},
		{"gemini", sqlc.AgentPresetGemini, "gemini"},
		{"pi", sqlc.AgentPresetPi, "pi"},
		{"custom", sqlc.AgentPresetCustom, ""},
	}
	for _, tc := range cases {
		preset, ok := parseAgentPreset(tc.raw)
		if !ok || preset != tc.wantPreset {
			t.Fatalf("parseAgentPreset(%q) = (%q, %v), want (%q, true)", tc.raw, preset, ok, tc.wantPreset)
		}
		if got := defaultBinaryForPreset(preset); got != tc.wantBinary {
			t.Fatalf("defaultBinaryForPreset(%q) = %q, want %q", preset, got, tc.wantBinary)
		}
	}
	if _, ok := parseAgentPreset("bash"); ok {
		t.Fatal("expected unsupported preset to be rejected")
	}
}

func TestValidateCLIBinary(t *testing.T) {
	valid := []string{"claude", "/usr/local/bin/codex", "C:\\tools\\opencode.exe", "my-agent_v2"}
	for _, v := range valid {
		if got, ok := validateCLIBinary(v); !ok || got != v {
			t.Fatalf("validateCLIBinary(%q) = (%q, %v), want valid", v, got, ok)
		}
	}

	invalid := []string{
		"",
		"   ",
		"claude --dangerously-skip",
		"claude;rm -rf /",
		"claude|cat",
		"$(whoami)",
		"claude\nsh",
	}
	for _, v := range invalid {
		if _, ok := validateCLIBinary(v); ok {
			t.Fatalf("expected validateCLIBinary(%q) to fail", v)
		}
	}
}

func TestValidateModelAndExtraArgs(t *testing.T) {
	m := " claude-sonnet-4-6 "
	got, ok := validateModelName(&m)
	if !ok || got == nil || *got != "claude-sonnet-4-6" {
		t.Fatalf("validateModelName valid: got (%v, %v)", got, ok)
	}

	empty := "   "
	got, ok = validateModelName(&empty)
	if !ok || got != nil {
		t.Fatalf("validateModelName blank: got (%v, %v), want (nil, true)", got, ok)
	}

	badModel := "gpt-5 --extra"
	if _, ok := validateModelName(&badModel); ok {
		t.Fatal("expected model with spaces to be rejected")
	}

	args, ok := validateExtraArgs([]string{" --max-turns ", "", "15"})
	if !ok || len(args) != 2 || args[0] != "--max-turns" || args[1] != "15" {
		t.Fatalf("validateExtraArgs valid: got (%v, %v)", args, ok)
	}
	if _, ok := validateExtraArgs([]string{"--foo\nbar"}); ok {
		t.Fatal("expected arg with newline to be rejected")
	}
}

func TestValidateBranchNameAndPrefix(t *testing.T) {
	validBranches := []string{"main", "develop", "release/v2.0"}
	for _, b := range validBranches {
		v := b
		got, ok := validateGitBranchName(&v)
		if !ok || got == nil || *got != b {
			t.Fatalf("validateGitBranchName(%q) = (%v, %v), want valid", b, got, ok)
		}
	}

	invalidBranches := []string{"-main", "/main", "main/", "a..b", "a//b", "feat@{1}", "branch with space", "bad.lock"}
	for _, b := range invalidBranches {
		v := b
		if _, ok := validateGitBranchName(&v); ok {
			t.Fatalf("expected validateGitBranchName(%q) to fail", b)
		}
	}

	validPrefixes := []string{"warden/fix-", "sec/", "auto-fix_"}
	for _, p := range validPrefixes {
		if got, ok := validateBranchPrefix(p); !ok || got != p {
			t.Fatalf("validateBranchPrefix(%q) = (%q, %v), want valid", p, got, ok)
		}
	}

	invalidPrefixes := []string{"", "-warden/", "/warden/", "warden..fix/", "warden//fix/", "bad prefix/"}
	for _, p := range invalidPrefixes {
		if _, ok := validateBranchPrefix(p); ok {
			t.Fatalf("expected validateBranchPrefix(%q) to fail", p)
		}
	}
}
