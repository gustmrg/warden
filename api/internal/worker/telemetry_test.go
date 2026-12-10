package worker

import (
	"math"
	"strings"
	"testing"
)

func assertInt64Ptr(t *testing.T, label string, got *int64, want int64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s = nil, want %d", label, want)
	}
	if *got != want {
		t.Fatalf("%s = %d, want %d", label, *got, want)
	}
}

func assertFloat64Ptr(t *testing.T, label string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s = nil, want %f", label, want)
	}
	if math.Abs(*got-want) > 1e-9 {
		t.Fatalf("%s = %f, want %f", label, *got, want)
	}
}

func TestTelemetryCollectorClaudeAuthoritativeResult(t *testing.T) {
	c := NewTelemetryCollector()
	stream := strings.Join([]string{
		`{"type":"system","subtype":"init","model":"claude-sonnet-4-6"}`,
		`{"type":"assistant","message":{"model":"claude-sonnet-4-6","usage":{"input_tokens":500,"output_tokens":100}}}`,
		`{"type":"assistant","message":{"model":"claude-sonnet-4-6","usage":{"input_tokens":700,"output_tokens":150}}}`,
		`{"type":"result","total_cost_usd":0.045,"usage":{"input_tokens":2000,"output_tokens":450,"cache_read_input_tokens":8000,"cache_creation_input_tokens":500}}`,
	}, "\n") + "\n"

	_, _ = c.Write([]byte(stream))
	c.Flush()
	got := c.Result()

	if got.Model != "claude-sonnet-4-6" {
		t.Fatalf("Model = %q, want claude-sonnet-4-6", got.Model)
	}
	if got.Usage == nil {
		t.Fatal("Usage = nil")
	}
	assertInt64Ptr(t, "InputTokens", got.Usage.InputTokens, 2000)
	assertInt64Ptr(t, "OutputTokens", got.Usage.OutputTokens, 450)
	assertInt64Ptr(t, "CacheReadTokens", got.Usage.CacheReadTokens, 8000)
	assertInt64Ptr(t, "CacheWriteTokens", got.Usage.CacheWriteTokens, 500)
	assertInt64Ptr(t, "TotalTokens", got.Usage.TotalTokens, 10950)
	assertFloat64Ptr(t, "CostUSD", got.Usage.CostUSD, 0.045)
}

func TestTelemetryCollectorClaudeFallbackWithoutResult(t *testing.T) {
	c := NewTelemetryCollector()
	stream := strings.Join([]string{
		`{"type":"assistant","message":{"model":"claude-opus-4-6","usage":{"input_tokens":500,"output_tokens":100,"cache_read_input_tokens":1000}}}`,
		`{"type":"assistant","message":{"model":"claude-opus-4-6","usage":{"input_tokens":300,"output_tokens":200}}}`,
	}, "\n")

	_, _ = c.Write([]byte(stream))
	c.Flush()
	got := c.Result()

	if got.Model != "claude-opus-4-6" {
		t.Fatalf("Model = %q, want claude-opus-4-6", got.Model)
	}
	if got.Usage == nil {
		t.Fatal("Usage = nil")
	}
	assertInt64Ptr(t, "InputTokens", got.Usage.InputTokens, 800)
	assertInt64Ptr(t, "OutputTokens", got.Usage.OutputTokens, 300)
	assertInt64Ptr(t, "CacheReadTokens", got.Usage.CacheReadTokens, 1000)
	assertInt64Ptr(t, "TotalTokens", got.Usage.TotalTokens, 2100)
	if got.Usage.CostUSD != nil {
		t.Fatalf("CostUSD = %v, want nil when result event did not arrive", *got.Usage.CostUSD)
	}
}

func TestTelemetryCollectorPiAccumulatesMessages(t *testing.T) {
	c := NewTelemetryCollector()
	stream := strings.Join([]string{
		`{"type":"agent_start"}`,
		`{"type":"message_end","message":{"role":"assistant","model":"anthropic/claude-sonnet-4-6","usage":{"input":1000,"output":250,"cacheRead":500,"cacheWrite":100,"totalTokens":1850,"cost":{"total":0.012}}}}`,
		`{"type":"message_end","message":{"role":"toolResult","content":"ok"}}`,
		`{"type":"message_end","message":{"role":"assistant","model":"anthropic/claude-sonnet-4-6","usage":{"input":400,"output":150,"totalTokens":550,"cost":{"total":0.008}}}}`,
	}, "\n")

	_, _ = c.Write([]byte(stream))
	c.Flush()
	got := c.Result()

	if got.Model != "anthropic/claude-sonnet-4-6" {
		t.Fatalf("Model = %q, want anthropic/claude-sonnet-4-6", got.Model)
	}
	if got.Usage == nil {
		t.Fatal("Usage = nil")
	}
	assertInt64Ptr(t, "InputTokens", got.Usage.InputTokens, 1400)
	assertInt64Ptr(t, "OutputTokens", got.Usage.OutputTokens, 400)
	assertInt64Ptr(t, "CacheReadTokens", got.Usage.CacheReadTokens, 500)
	assertInt64Ptr(t, "CacheWriteTokens", got.Usage.CacheWriteTokens, 100)
	assertInt64Ptr(t, "TotalTokens", got.Usage.TotalTokens, 2400)
	assertFloat64Ptr(t, "CostUSD", got.Usage.CostUSD, 0.020)
}

func TestTelemetryCollectorOpenCodeAccumulatesSteps(t *testing.T) {
	c := NewTelemetryCollector()
	stream := strings.Join([]string{
		`{"type":"step_finish","part":{"model":"openai/gpt-5","tokens":{"input":800,"output":120,"cache":{"read":300,"write":50}},"cost":0.004}}`,
		`{"type":"step_finish","part":{"tokens":{"input":200,"output":80,"cache":{"read":100,"write":0}},"cost":0.002}}`,
	}, "\n")

	_, _ = c.Write([]byte(stream))
	c.Flush()
	got := c.Result()

	if got.Model != "openai/gpt-5" {
		t.Fatalf("Model = %q, want openai/gpt-5", got.Model)
	}
	if got.Usage == nil {
		t.Fatal("Usage = nil")
	}
	assertInt64Ptr(t, "InputTokens", got.Usage.InputTokens, 1000)
	assertInt64Ptr(t, "OutputTokens", got.Usage.OutputTokens, 200)
	assertInt64Ptr(t, "CacheReadTokens", got.Usage.CacheReadTokens, 400)
	assertInt64Ptr(t, "CacheWriteTokens", got.Usage.CacheWriteTokens, 50)
	assertInt64Ptr(t, "TotalTokens", got.Usage.TotalTokens, 1650)
	assertFloat64Ptr(t, "CostUSD", got.Usage.CostUSD, 0.006)
}

func TestTelemetryCollectorCodexAndGeminiWithoutCost(t *testing.T) {
	codex := NewTelemetryCollector()
	_, _ = codex.Write([]byte(strings.Join([]string{
		`{"type":"thread.started","thread_id":"th_1"}`,
		`{"type":"turn.completed","usage":{"input_tokens":500,"cached_input_tokens":200,"output_tokens":120}}`,
		`{"type":"turn.completed","usage":{"input_tokens":300,"cached_input_tokens":100,"output_tokens":80}}`,
	}, "\n")))
	codex.Flush()
	gotCodex := codex.Result()
	if gotCodex.Usage == nil {
		t.Fatal("codex Usage = nil")
	}
	assertInt64Ptr(t, "codex InputTokens", gotCodex.Usage.InputTokens, 800)
	assertInt64Ptr(t, "codex CacheReadTokens", gotCodex.Usage.CacheReadTokens, 300)
	assertInt64Ptr(t, "codex OutputTokens", gotCodex.Usage.OutputTokens, 200)
	// OpenAI input_tokens already includes cached_input_tokens.
	assertInt64Ptr(t, "codex TotalTokens", gotCodex.Usage.TotalTokens, 1000)
	if gotCodex.Usage.CostUSD != nil {
		t.Fatalf("codex CostUSD = %v, want nil", *gotCodex.Usage.CostUSD)
	}

	gemini := NewTelemetryCollector()
	_, _ = gemini.Write([]byte(strings.Join([]string{
		`{"type":"init","model":"gemini-2.5-pro"}`,
		`{"type":"result","status":"success","stats":{"promptTokens":700,"responseTokens":200,"cached":150,"totalTokens":900}}`,
	}, "\n")))
	gemini.Flush()
	gotGemini := gemini.Result()
	if gotGemini.Model != "gemini-2.5-pro" {
		t.Fatalf("gemini Model = %q, want gemini-2.5-pro", gotGemini.Model)
	}
	if gotGemini.Usage == nil {
		t.Fatal("gemini Usage = nil")
	}
	assertInt64Ptr(t, "gemini InputTokens", gotGemini.Usage.InputTokens, 700)
	assertInt64Ptr(t, "gemini OutputTokens", gotGemini.Usage.OutputTokens, 200)
	assertInt64Ptr(t, "gemini CacheReadTokens", gotGemini.Usage.CacheReadTokens, 150)
	assertInt64Ptr(t, "gemini TotalTokens", gotGemini.Usage.TotalTokens, 900)
	if gotGemini.Usage.CostUSD != nil {
		t.Fatalf("gemini CostUSD = %v, want nil", *gotGemini.Usage.CostUSD)
	}
}

func TestTelemetryCollectorSkipsOversizedLinesAndPlainText(t *testing.T) {
	c := NewTelemetryCollector()
	huge := `{"type":"tool_result","output":"` + strings.Repeat("x", maxTelemetryLineBytes+1024) + `"}` + "\n"
	_, _ = c.Write([]byte("plain text line\n"))
	_, _ = c.Write([]byte(huge))
	_, _ = c.Write([]byte(`{"type":"result","total_cost_usd":0.01,"usage":{"input_tokens":100,"output_tokens":50}}` + "\n"))
	c.Flush()

	got := c.Result()
	if got.Usage == nil {
		t.Fatal("Usage = nil after oversized line")
	}
	assertInt64Ptr(t, "TotalTokens", got.Usage.TotalTokens, 150)
	assertFloat64Ptr(t, "CostUSD", got.Usage.CostUSD, 0.01)

	plain := NewTelemetryCollector()
	_, _ = plain.Write([]byte("Installing deps...\nAll tests passed.\n"))
	plain.Flush()
	gotPlain := plain.Result()
	if gotPlain.Model != "" || gotPlain.Usage != nil {
		t.Fatalf("expected empty telemetry for plain output, got %+v", gotPlain)
	}
}
