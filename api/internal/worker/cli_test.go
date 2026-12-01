package worker

import (
	"slices"
	"strings"
	"testing"

	"warden/api/internal/remediation"
	"warden/api/internal/store/sqlc"
)

func strPtr(s string) *string { return &s }

func TestBuildAgentCommandPresets(t *testing.T) {
	cases := []struct {
		name      string
		agent     remediation.ClaimedAgentConfig
		wantBin   string
		wantArgs  []string
		wantError bool
	}{
		{
			name: "claude with model and extra args",
			agent: remediation.ClaimedAgentConfig{
				Name:      "Claude",
				Preset:    sqlc.AgentPresetClaude,
				Binary:    "claude",
				Model:     strPtr("claude-sonnet-4-6"),
				ExtraArgs: []string{"--max-turns", "12"},
			},
			wantBin:  "claude",
			wantArgs: []string{"-p", "--permission-mode", "acceptEdits", "--model", "claude-sonnet-4-6", "--max-turns", "12"},
		},
		{
			name: "codex uses workspace-write sandbox and ends with stdin dash",
			agent: remediation.ClaimedAgentConfig{
				Name:      "Codex",
				Preset:    sqlc.AgentPresetCodex,
				Binary:    "codex",
				Model:     strPtr("o3"),
				ExtraArgs: []string{"-c", "sandbox_workspace_write.network_access=true"},
			},
			wantBin:  "codex",
			wantArgs: []string{"exec", "--sandbox", "workspace-write", "--model", "o3", "-c", "sandbox_workspace_write.network_access=true", "-"},
		},
		{
			name: "codex keeps a sandbox mode set in extra args",
			agent: remediation.ClaimedAgentConfig{
				Name:      "Codex",
				Preset:    sqlc.AgentPresetCodex,
				Binary:    "codex",
				ExtraArgs: []string{"--sandbox=danger-full-access"},
			},
			wantBin:  "codex",
			wantArgs: []string{"exec", "--sandbox=danger-full-access", "-"},
		},
		{
			name: "opencode",
			agent: remediation.ClaimedAgentConfig{
				Name:   "OpenCode",
				Preset: sqlc.AgentPresetOpencode,
				Binary: "opencode",
			},
			wantBin:  "opencode",
			wantArgs: []string{"run"},
		},
		{
			name: "gemini",
			agent: remediation.ClaimedAgentConfig{
				Name:   "Gemini",
				Preset: sqlc.AgentPresetGemini,
				Binary: "gemini",
				Model:  strPtr("gemini-2.5-pro"),
			},
			wantBin:  "gemini",
			wantArgs: []string{"-p", "", "--model", "gemini-2.5-pro"},
		},
		{
			name: "custom binary",
			agent: remediation.ClaimedAgentConfig{
				Name:      "Custom",
				Preset:    sqlc.AgentPresetCustom,
				Binary:    "/usr/local/bin/my-agent",
				ExtraArgs: []string{"--non-interactive"},
			},
			wantBin:  "/usr/local/bin/my-agent",
			wantArgs: []string{"--non-interactive"},
		},
		{
			name: "empty binary fails",
			agent: remediation.ClaimedAgentConfig{
				Name:   "Broken",
				Preset: sqlc.AgentPresetClaude,
				Binary: "",
			},
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin, args, err := BuildAgentCommand(tc.agent)
			if tc.wantError {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if bin != tc.wantBin || !slices.Equal(args, tc.wantArgs) {
				t.Fatalf("got (%q, %v), want (%q, %v)", bin, args, tc.wantBin, tc.wantArgs)
			}
		})
	}
}

func TestSanitizedAgentEnvStripsWardenSecrets(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_secret")
	t.Setenv("DATABASE_URL", "postgres://secret")
	t.Setenv("ENCRYPTION_KEY", "base64secret")
	t.Setenv("WARDEN_WORKER_TOKEN", "worker_secret")

	env := SanitizedAgentEnv()
	for _, entry := range env {
		for _, blocked := range []string{"GITHUB_TOKEN=", "DATABASE_URL=", "ENCRYPTION_KEY=", "WARDEN_WORKER_TOKEN="} {
			if strings.HasPrefix(strings.ToUpper(entry), blocked) {
				t.Fatalf("expected %s to be stripped from agent env", blocked)
			}
		}
	}
}

func TestExecCLIRunnerPreflightRejectsMissingBinary(t *testing.T) {
	err := (&ExecCLIRunner{}).Preflight(remediation.ClaimedAgentConfig{
		Name:   "Missing agent",
		Preset: sqlc.AgentPresetCustom,
		Binary: "warden-missing-agent-cli",
	})
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("expected missing binary error, got %v", err)
	}
}
