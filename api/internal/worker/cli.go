package worker

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"warden/api/internal/remediation"
	"warden/api/internal/store/sqlc"
)

const maxCapturedLogBytes = 64 * 1024

// wardenSecretEnvVars are stripped from the coding agent process environment so repository
// code or build scripts can never read Warden's own credentials.
var wardenSecretEnvVars = []string{
	"GITHUB_TOKEN",
	"DATABASE_URL",
	"ENCRYPTION_KEY",
	"WARDEN_WORKER_TOKEN",
	"GOOGLE_CLIENT_SECRET",
	"NVD_API_KEY",
}

// BuildAgentCommand constructs the non-interactive executable and argument slice for a profile.
// The prompt is always passed over stdin rather than shell arguments.
func BuildAgentCommand(agent remediation.ClaimedAgentConfig) (string, []string, error) {
	binary := strings.TrimSpace(agent.Binary)
	if binary == "" {
		return "", nil, fmt.Errorf("agent profile %q has an empty CLI binary", agent.Name)
	}

	model := ""
	if agent.Model != nil {
		model = strings.TrimSpace(*agent.Model)
	}

	var args []string
	switch agent.Preset {
	case sqlc.AgentPresetClaude:
		args = append(args, "-p", "--permission-mode", "acceptEdits")
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, agent.ExtraArgs...)
	case sqlc.AgentPresetCodex:
		// Codex CLI dropped --full-auto from `codex exec`; workspace-write is its non-interactive
		// equivalent. Repeating --sandbox makes the CLI exit, so a mode set in extra args wins.
		args = append(args, "exec")
		if !hasCodexSandboxArg(agent.ExtraArgs) {
			args = append(args, "--sandbox", "workspace-write")
		}
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, agent.ExtraArgs...)
		args = append(args, "-")
	case sqlc.AgentPresetOpencode:
		args = append(args, "run")
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, agent.ExtraArgs...)
	case sqlc.AgentPresetGemini:
		args = append(args, "-p", "")
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, agent.ExtraArgs...)
	case sqlc.AgentPresetCustom:
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, agent.ExtraArgs...)
	default:
		return "", nil, fmt.Errorf("unsupported agent preset %q", agent.Preset)
	}

	return binary, args, nil
}

func hasCodexSandboxArg(args []string) bool {
	for _, a := range args {
		if a == "-s" || a == "--sandbox" || strings.HasPrefix(a, "--sandbox=") ||
			a == "--dangerously-bypass-approvals-and-sandbox" {
			return true
		}
	}
	return false
}

// SanitizedAgentEnv returns os.Environ() with Warden's own secret variables removed.
func SanitizedAgentEnv() []string {
	return append(filteredEnvWithout(wardenSecretEnvVars...), "GIT_TERMINAL_PROMPT=0", "CI=true")
}

// DetectAvailableCLIs probes PATH for common agent and tooling binaries.
func DetectAvailableCLIs() []string {
	candidates := []string{"claude", "codex", "opencode", "gemini", "git", "trivy"}
	found := make([]string, 0, len(candidates))
	for _, bin := range candidates {
		if _, err := exec.LookPath(bin); err == nil {
			found = append(found, bin)
		}
	}
	return found
}

type CLIRunRequest struct {
	Agent       remediation.ClaimedAgentConfig
	WorktreeDir string
	LogFile     string
	Prompt      string
	// Output, when set, receives a live copy of the agent's stdout and stderr.
	Output io.Writer
}

type CLIRunResult struct {
	OutputTail string
	Summary    string
}

type CLIRunner interface {
	// Preflight fails fast when the agent CLI cannot be started on this host.
	Preflight(agent remediation.ClaimedAgentConfig) error
	Run(ctx context.Context, req CLIRunRequest) (CLIRunResult, error)
}

type ExecCLIRunner struct{}

func (r *ExecCLIRunner) Preflight(agent remediation.ClaimedAgentConfig) error {
	binary, _, err := BuildAgentCommand(agent)
	if err != nil {
		return err
	}
	if _, err := exec.LookPath(binary); err != nil {
		return fmt.Errorf("coding agent CLI %q for profile %q is not installed on this worker host or not on PATH", binary, agent.Name)
	}
	return nil
}

type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newTailBuffer(max int) *tailBuffer {
	return &tailBuffer{max: max}
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}

func extractAgentSummary(output string) string {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) <= 2000 {
		return trimmed
	}
	return "…\n" + strings.TrimSpace(trimmed[len(trimmed)-2000:])
}

func (r *ExecCLIRunner) Run(ctx context.Context, req CLIRunRequest) (CLIRunResult, error) {
	binary, args, err := BuildAgentCommand(req.Agent)
	if err != nil {
		return CLIRunResult{}, err
	}

	tail := newTailBuffer(maxCapturedLogBytes)
	writers := []io.Writer{tail}
	if req.Output != nil {
		writers = append(writers, req.Output)
	}

	if strings.TrimSpace(req.LogFile) != "" {
		if mkErr := os.MkdirAll(filepath.Dir(req.LogFile), 0o755); mkErr == nil {
			if f, openErr := os.Create(req.LogFile); openErr == nil {
				defer f.Close()
				writers = append(writers, f)
			}
		}
	}
	writer := io.MultiWriter(writers...)

	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = req.WorktreeDir
	cmd.Env = SanitizedAgentEnv()
	cmd.Stdin = strings.NewReader(req.Prompt)
	cmd.Stdout = writer
	cmd.Stderr = writer

	runErr := cmd.Run()
	out := tail.String()
	res := CLIRunResult{
		OutputTail: out,
		Summary:    extractAgentSummary(out),
	}
	if runErr != nil {
		return res, fmt.Errorf("agent CLI %q failed: %w", binary, runErr)
	}
	return res, nil
}
