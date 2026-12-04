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
			wantBin: "claude",
			wantArgs: []string{
				"-p", "--permission-mode", "acceptEdits",
				"--output-format", "stream-json", "--verbose", "--include-partial-messages",
				"--model", "claude-sonnet-4-6", "--max-turns", "12",
			},
		},
		{
			name: "claude respects user output-format override",
			agent: remediation.ClaimedAgentConfig{
				Name:      "Claude",
				Preset:    sqlc.AgentPresetClaude,
				Binary:    "claude",
				ExtraArgs: []string{"--output-format=text"},
			},
			wantBin:  "claude",
			wantArgs: []string{"-p", "--permission-mode", "acceptEdits", "--output-format=text"},
		},
		{
			name: "codex uses json and workspace-write sandbox and ends with stdin dash",
			agent: remediation.ClaimedAgentConfig{
				Name:      "Codex",
				Preset:    sqlc.AgentPresetCodex,
				Binary:    "codex",
				Model:     strPtr("o3"),
				ExtraArgs: []string{"-c", "sandbox_workspace_write.network_access=true"},
			},
			wantBin:  "codex",
			wantArgs: []string{"exec", "--json", "--sandbox", "workspace-write", "--model", "o3", "-c", "sandbox_workspace_write.network_access=true", "-"},
		},
		{
			name: "codex keeps a sandbox mode and json flag set in extra args",
			agent: remediation.ClaimedAgentConfig{
				Name:      "Codex",
				Preset:    sqlc.AgentPresetCodex,
				Binary:    "codex",
				ExtraArgs: []string{"--json", "--sandbox=danger-full-access"},
			},
			wantBin:  "codex",
			wantArgs: []string{"exec", "--json", "--sandbox=danger-full-access", "-"},
		},
		{
			name: "opencode adds format json",
			agent: remediation.ClaimedAgentConfig{
				Name:   "OpenCode",
				Preset: sqlc.AgentPresetOpencode,
				Binary: "opencode",
			},
			wantBin:  "opencode",
			wantArgs: []string{"run", "--format", "json"},
		},
		{
			name: "opencode respects format override",
			agent: remediation.ClaimedAgentConfig{
				Name:      "OpenCode",
				Preset:    sqlc.AgentPresetOpencode,
				Binary:    "opencode",
				ExtraArgs: []string{"--format", "default"},
			},
			wantBin:  "opencode",
			wantArgs: []string{"run", "--format", "default"},
		},
		{
			name: "gemini adds stream-json output format",
			agent: remediation.ClaimedAgentConfig{
				Name:   "Gemini",
				Preset: sqlc.AgentPresetGemini,
				Binary: "gemini",
				Model:  strPtr("gemini-2.5-pro"),
			},
			wantBin:  "gemini",
			wantArgs: []string{"-p", "", "--output-format", "stream-json", "--model", "gemini-2.5-pro"},
		},
		{
			name: "gemini respects output-format override",
			agent: remediation.ClaimedAgentConfig{
				Name:      "Gemini",
				Preset:    sqlc.AgentPresetGemini,
				Binary:    "gemini",
				ExtraArgs: []string{"-o", "text"},
			},
			wantBin:  "gemini",
			wantArgs: []string{"-p", "", "-o", "text"},
		},
		{
			name: "pi adds mode json by default",
			agent: remediation.ClaimedAgentConfig{
				Name:   "Pi",
				Preset: sqlc.AgentPresetPi,
				Binary: "pi",
				Model:  strPtr("anthropic/claude-sonnet-4-6"),
			},
			wantBin:  "pi",
			wantArgs: []string{"--mode", "json", "--model", "anthropic/claude-sonnet-4-6"},
		},
		{
			name: "pi respects mode override",
			agent: remediation.ClaimedAgentConfig{
				Name:      "Pi",
				Preset:    sqlc.AgentPresetPi,
				Binary:    "pi",
				ExtraArgs: []string{"--mode", "text"},
			},
			wantBin:  "pi",
			wantArgs: []string{"--mode", "text"},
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

func TestExtractAgentSummary(t *testing.T) {
	cases := []struct {
		name   string
		output string
		want   string
	}{
		{
			name:   "plain text stays unchanged",
			output: "Updated lodash to 4.17.21 and ran tests.",
			want:   "Updated lodash to 4.17.21 and ran tests.",
		},
		{
			name: "pi jsonl message_end",
			output: strings.Join([]string{
				`{"type":"agent_start"}`,
				`{"type":"message_update","assistantMessageEvent":{"type":"text_delta","delta":"Working..."}}`,
				`{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"Upgraded axios to 1.8.2."}]}}`,
			}, "\n"),
			want: "Upgraded axios to 1.8.2.",
		},
		{
			name: "claude stream-json result",
			output: strings.Join([]string{
				`{"type":"system","subtype":"init"}`,
				`{"type":"assistant","message":{"content":[{"type":"text","text":"Checking package.json"}]}}`,
				`{"type":"result","result":"Bumped cross-spawn to 7.0.6 and verified tests pass."}`,
			}, "\n"),
			want: "Bumped cross-spawn to 7.0.6 and verified tests pass.",
		},
		{
			name: "codex jsonl agent_message",
			output: strings.Join([]string{
				`{"type":"thread.started","thread_id":"t1"}`,
				`{"type":"item.completed","item":{"type":"agent_message","text":"Patched vulnerability in go.mod."}}`,
			}, "\n"),
			want: "Patched vulnerability in go.mod.",
		},
		{
			name: "opencode jsonl text",
			output: strings.Join([]string{
				`{"type":"step_start"}`,
				`{"type":"text","part":{"type":"text","text":"All checks passed."}}`,
			}, "\n"),
			want: "All checks passed.",
		},
		{
			name: "gemini stream-json result",
			output: strings.Join([]string{
				`{"type":"init","model":"gemini-2.5-pro"}`,
				`{"type":"message","role":"assistant","content":"Done fixing deps."}`,
				`{"type":"result","status":"success","response":"Done fixing deps."}`,
			}, "\n"),
			want: "Done fixing deps.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractAgentSummary(tc.output); got != tc.want {
				t.Fatalf("extractAgentSummary() = %q, want %q", got, tc.want)
			}
		})
	}
}
