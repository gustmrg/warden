package worker

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLogStreamCompactsDeltasAndPreservesEvents(t *testing.T) {
	stream := NewLogStream()

	lines := []string{
		`{"type":"system","subtype":"init","model":"claude-sonnet-4-6"}`,
		`{"type":"system","subtype":"hook_response","output":"noise"}`,
		`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Checking "}}}`,
		`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"deps"}}}`,
		`{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"tool_use","id":"tu_1","name":"Bash"}}}`,
		`{"type":"assistant","message":{"content":[{"type":"text","text":"Checking deps"},{"type":"tool_use","id":"tu_1","name":"Bash","input":{"command":"go test ./..."}}]}}`,
		`{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu_1","content":"PASS","is_error":false}]}}`,
		`{"type":"rate_limit_event","status":"ok"}`,
		`{"type":"result","total_cost_usd":0.02,"result":"Done"}`,
	}

	// Write in arbitrary chunks to verify partial-line buffering.
	payload := strings.Join(lines, "\n") + "\n"
	_, _ = stream.Write([]byte(payload[:40]))
	_, _ = stream.Write([]byte(payload[40:180]))
	_, _ = stream.Write([]byte(payload[180:]))

	got := stream.DrainBatch(0)
	if strings.Contains(got, "content_block_delta") {
		t.Fatalf("expected token delta stream_event to be dropped, got:\n%s", got)
	}
	if strings.Contains(got, "hook_response") || strings.Contains(got, "rate_limit_event") {
		t.Fatalf("expected noisy lifecycle events to be dropped, got:\n%s", got)
	}
	for _, want := range []string{
		`"subtype":"init"`,
		`"content_block_start"`,
		`"type":"assistant"`,
		`"type":"user"`,
		`"type":"result"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected compacted log to retain %s, got:\n%s", want, got)
		}
	}
}

func TestLogStreamTruncatesOversizedToolOutputPreservingValidJSON(t *testing.T) {
	stream := NewLogStream()
	bigOutput := "START_MARKER\n" + strings.Repeat("x", 32*1024) + "\nEND_MARKER"
	raw, err := json.Marshal(map[string]any{
		"type": "user",
		"message": map[string]any{
			"content": []map[string]any{
				{"type": "tool_result", "tool_use_id": "tu_big", "content": bigOutput},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	_, _ = stream.Write(raw)
	stream.Flush()

	got := strings.TrimSpace(stream.DrainBatch(0))
	if len(got) >= len(raw) {
		t.Fatalf("expected oversized tool_result to be compacted: got %d bytes, raw %d bytes", len(got), len(raw))
	}

	var decoded map[string]any
	if err := json.Unmarshal([]byte(got), &decoded); err != nil {
		t.Fatalf("expected compacted line to remain valid JSON: %v", err)
	}
	if !strings.Contains(got, "START_MARKER") || !strings.Contains(got, "END_MARKER") || !strings.Contains(got, "bytes omitted") {
		t.Fatalf("expected head, tail, and omission marker in compacted output, got len=%d", len(got))
	}
}

func TestLogStreamDrainBatchRespectsMaxBytes(t *testing.T) {
	stream := NewLogStream()
	for range 5 {
		_, _ = stream.Write([]byte(strings.Repeat("a", 50) + "\n"))
	}

	first := stream.DrainBatch(110)
	if strings.Count(first, "\n") != 2 {
		t.Fatalf("expected 2 lines in first batch, got %q", first)
	}
	if !stream.HasPending() {
		t.Fatalf("expected remaining lines to still be pending")
	}

	rest := stream.DrainBatch(500)
	if strings.Count(rest, "\n") != 3 {
		t.Fatalf("expected 3 remaining lines, got %q", rest)
	}
	if stream.HasPending() {
		t.Fatalf("expected stream to be drained")
	}
}
