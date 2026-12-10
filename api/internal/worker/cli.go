package worker

import (
	"context"
	"encoding/json"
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
		if !hasFlag(agent.ExtraArgs, "--output-format") {
			args = append(args, "--output-format", "stream-json")
			if !hasFlag(agent.ExtraArgs, "--verbose") {
				args = append(args, "--verbose")
			}
			if !hasFlag(agent.ExtraArgs, "--include-partial-messages") {
				args = append(args, "--include-partial-messages")
			}
		}
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, agent.ExtraArgs...)
	case sqlc.AgentPresetCodex:
		// Codex CLI dropped --full-auto from `codex exec`; workspace-write is its non-interactive
		// equivalent. Repeating --sandbox makes the CLI exit, so a mode set in extra args wins.
		args = append(args, "exec")
		if !hasFlag(agent.ExtraArgs, "--json", "--experimental-json") {
			args = append(args, "--json")
		}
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
		if !hasFlag(agent.ExtraArgs, "--format") {
			args = append(args, "--format", "json")
		}
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, agent.ExtraArgs...)
	case sqlc.AgentPresetGemini:
		args = append(args, "-p", "")
		if !hasFlag(agent.ExtraArgs, "--output-format", "-o") {
			args = append(args, "--output-format", "stream-json")
		}
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, agent.ExtraArgs...)
	case sqlc.AgentPresetPi:
		if !hasFlag(agent.ExtraArgs, "--mode") {
			args = append(args, "--mode", "json")
		}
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

func hasFlag(args []string, names ...string) bool {
	for _, a := range args {
		for _, name := range names {
			if a == name || strings.HasPrefix(a, name+"=") {
				return true
			}
		}
	}
	return false
}

func hasCodexSandboxArg(args []string) bool {
	return hasFlag(args, "-s", "--sandbox", "--dangerously-bypass-approvals-and-sandbox")
}

// SanitizedAgentEnv returns os.Environ() with Warden's own secret variables removed.
func SanitizedAgentEnv() []string {
	return append(filteredEnvWithout(wardenSecretEnvVars...), "GIT_TERMINAL_PROMPT=0", "CI=true")
}

// DetectAvailableCLIs probes PATH for common agent and tooling binaries.
func DetectAvailableCLIs() []string {
	candidates := []string{"claude", "codex", "opencode", "gemini", "pi", "git", "trivy"}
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
	Telemetry  RunTelemetry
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
	if extracted := extractStructuredSummary(trimmed); extracted != "" {
		trimmed = extracted
	}
	if len(trimmed) <= 2000 {
		return trimmed
	}
	return "…\n" + strings.TrimSpace(trimmed[len(trimmed)-2000:])
}

// extractStructuredSummary pulls the final human-readable assistant text out of JSONL event
// streams emitted by Pi, Claude Code, Codex, OpenCode, or Gemini CLI. Returns "" for plain text.
func extractStructuredSummary(output string) string {
	var (
		jsonLines     int
		resultText    string
		lastMessage   string
		streamedText  strings.Builder
		hasStreamText bool
	)

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			continue
		}
		typ, _ := obj["type"].(string)
		if typ == "" {
			continue
		}
		jsonLines++

		switch typ {
		case "result":
			if s, ok := obj["result"].(string); ok && strings.TrimSpace(s) != "" {
				resultText = strings.TrimSpace(s)
			} else if s, ok := obj["response"].(string); ok && strings.TrimSpace(s) != "" {
				resultText = strings.TrimSpace(s)
			}
		case "assistant":
			if msg, ok := obj["message"].(map[string]any); ok {
				if txt := extractContentText(msg["content"]); txt != "" {
					lastMessage = txt
				}
			}
		case "message_end":
			if msg, ok := obj["message"].(map[string]any); ok {
				if role, _ := msg["role"].(string); role == "assistant" {
					if txt := extractContentText(msg["content"]); txt != "" {
						lastMessage = txt
						streamedText.Reset()
						hasStreamText = false
					}
				}
			}
		case "message_update":
			if ame, ok := obj["assistantMessageEvent"].(map[string]any); ok {
				if ameType, _ := ame["type"].(string); ameType == "text_delta" {
					if delta, _ := ame["delta"].(string); delta != "" {
						streamedText.WriteString(delta)
						hasStreamText = true
					}
				}
			}
		case "message":
			if role, _ := obj["role"].(string); role == "assistant" {
				if content, _ := obj["content"].(string); content != "" {
					streamedText.WriteString(content)
					hasStreamText = true
				}
			}
		case "item.completed":
			if item, ok := obj["item"].(map[string]any); ok {
				if itemType, _ := item["type"].(string); itemType == "agent_message" {
					if txt, _ := item["text"].(string); strings.TrimSpace(txt) != "" {
						lastMessage = strings.TrimSpace(txt)
					}
				}
			}
		case "text":
			if part, ok := obj["part"].(map[string]any); ok {
				if txt, _ := part["text"].(string); strings.TrimSpace(txt) != "" {
					lastMessage = strings.TrimSpace(txt)
				}
			} else if txt, _ := obj["text"].(string); strings.TrimSpace(txt) != "" {
				lastMessage = strings.TrimSpace(txt)
			}
		}
	}

	if jsonLines == 0 {
		return ""
	}
	if resultText != "" {
		return resultText
	}
	if hasStreamText {
		if s := strings.TrimSpace(streamedText.String()); s != "" {
			return s
		}
	}
	return strings.TrimSpace(lastMessage)
}

func extractContentText(content any) string {
	if s, ok := content.(string); ok {
		return strings.TrimSpace(s)
	}
	blocks, ok := content.([]any)
	if !ok {
		return ""
	}
	var parts []string
	for _, b := range blocks {
		m, ok := b.(map[string]any)
		if !ok {
			continue
		}
		if t, _ := m["type"].(string); t == "text" {
			if txt, _ := m["text"].(string); strings.TrimSpace(txt) != "" {
				parts = append(parts, strings.TrimSpace(txt))
			}
		}
	}
	return strings.Join(parts, "\n\n")
}

func (r *ExecCLIRunner) Run(ctx context.Context, req CLIRunRequest) (CLIRunResult, error) {
	binary, args, err := BuildAgentCommand(req.Agent)
	if err != nil {
		return CLIRunResult{}, err
	}

	tail := newTailBuffer(maxCapturedLogBytes)
	telemetry := NewTelemetryCollector()
	writers := []io.Writer{tail, telemetry}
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
	telemetry.Flush()
	out := tail.String()
	res := CLIRunResult{
		OutputTail: out,
		Summary:    extractAgentSummary(out),
		Telemetry:  telemetry.Result(),
	}
	if runErr != nil {
		return res, fmt.Errorf("agent CLI %q failed: %w", binary, runErr)
	}
	return res, nil
}
