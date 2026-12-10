package worker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

const (
	maxCompactedEventBytes = 16 * 1024
	maxFieldHeadBytes      = 6 * 1024
	maxFieldTailBytes      = 2 * 1024
	maxPlainLineBytes      = 16 * 1024
	defaultDrainBatchBytes = 192 * 1024
)

// LogStream captures agent stdout/stderr incrementally, compacting high-volume JSONL token
// deltas and oversized individual tool outputs while preserving the complete run timeline.
type LogStream struct {
	mu      sync.Mutex
	partial bytes.Buffer
	lines   []string
	queued  int
}

func NewLogStream() *LogStream {
	return &LogStream{}
}

func (s *LogStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	start := 0
	for i, b := range p {
		if b == '\n' {
			s.partial.Write(p[start:i])
			s.ingestLineLocked(s.partial.String())
			s.partial.Reset()
			start = i + 1
		}
	}
	if start < len(p) {
		s.partial.Write(p[start:])
	}
	return len(p), nil
}

// Flush processes any trailing partial line without a terminating newline.
func (s *LogStream) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.partial.Len() > 0 {
		s.ingestLineLocked(s.partial.String())
		s.partial.Reset()
	}
}

// DrainBatch pops up to maxBytes of compacted lines (always at least one line when non-empty).
func (s *LogStream) DrainBatch(maxBytes int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.lines) == 0 {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = defaultDrainBatchBytes
	}

	var out strings.Builder
	consumed := 0
	for consumed < len(s.lines) {
		line := s.lines[consumed]
		needed := len(line) + 1
		if consumed > 0 && out.Len()+needed > maxBytes {
			break
		}
		out.WriteString(line)
		out.WriteByte('\n')
		consumed++
	}

	s.queued -= out.Len()
	if s.queued < 0 {
		s.queued = 0
	}
	s.lines = s.lines[consumed:]
	if len(s.lines) == 0 {
		s.lines = nil
	}
	return out.String()
}

// HasPending reports whether there are compacted lines waiting to be drained.
func (s *LogStream) HasPending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.lines) > 0
}

func (s *LogStream) ingestLineLocked(raw string) {
	line, ok := compactLogLine(raw)
	if !ok {
		return
	}
	s.lines = append(s.lines, line)
	s.queued += len(line) + 1
}

// compactLogLine filters out redundant streaming token-delta events and bounds oversized
// field values inside individual JSONL events so earlier log entries are never evicted.
func compactLogLine(raw string) (string, bool) {
	trimmed := strings.TrimRight(raw, "\r")
	if strings.TrimSpace(trimmed) == "" {
		return "", false
	}

	candidate := strings.TrimSpace(trimmed)
	if strings.HasPrefix(candidate, "{") && strings.HasSuffix(candidate, "}") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(candidate), &obj); err == nil {
			if typ, ok := obj["type"].(string); ok && typ != "" {
				if shouldDropJSONLEvent(typ, obj) {
					return "", false
				}
				if len(candidate) <= maxCompactedEventBytes {
					return candidate, true
				}
				compacted := truncateLargeJSONStrings(obj)
				if encoded, err := json.Marshal(compacted); err == nil {
					return string(encoded), true
				}
			}
		}
	}

	if len(trimmed) > maxPlainLineBytes {
		return truncateMiddleUTF8(trimmed, maxFieldHeadBytes, maxFieldTailBytes), true
	}
	return trimmed, true
}

func shouldDropJSONLEvent(typ string, obj map[string]any) bool {
	switch typ {
	case "turn_start", "turn_end", "message_start", "session",
		"turn.started", "step_start", "ping", "rate_limit_event":
		return true

	case "stream_event":
		// Claude Code --include-partial-messages emits one JSONL line per token delta; keep only
		// tool_use starts so the UI shows an active spinner immediately, since full content arrives
		// in the consolidated `assistant` event.
		ev, ok := obj["event"].(map[string]any)
		if !ok {
			return true
		}
		if evType, _ := ev["type"].(string); evType == "content_block_start" {
			if cb, ok := ev["content_block"].(map[string]any); ok {
				if cbType, _ := cb["type"].(string); cbType == "tool_use" {
					return false
				}
			}
		}
		return true

	case "message_update":
		// Pi emits per-token deltas before `message_end`; keep toolcall_end and error updates.
		ame, ok := obj["assistantMessageEvent"].(map[string]any)
		if !ok {
			return true
		}
		ameType, _ := ame["type"].(string)
		return ameType != "toolcall_end" && ameType != "error"

	case "item.updated":
		// Codex emits item.started and item.completed with full content; drop noisy deltas.
		return true

	case "system":
		// Keep session init; drop internal hook/status noise that floods the feed.
		sub, _ := obj["subtype"].(string)
		return sub != "init"
	}

	return false
}

func truncateLargeJSONStrings(v any) any {
	switch val := v.(type) {
	case string:
		if len(val) > maxFieldHeadBytes+maxFieldTailBytes+128 {
			return truncateMiddleUTF8(val, maxFieldHeadBytes, maxFieldTailBytes)
		}
		return val
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = truncateLargeJSONStrings(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[k] = truncateLargeJSONStrings(item)
		}
		return out
	default:
		return v
	}
}

func truncateMiddleUTF8(s string, headMax, tailMax int) string {
	if len(s) <= headMax+tailMax+64 {
		return s
	}
	headEnd := headMax
	for headEnd > 0 && (s[headEnd]&0xc0) == 0x80 {
		headEnd--
	}
	tailStart := len(s) - tailMax
	for tailStart < len(s) && (s[tailStart]&0xc0) == 0x80 {
		tailStart++
	}
	omitted := tailStart - headEnd
	if omitted <= 0 {
		return s
	}
	return fmt.Sprintf("%s\n… (%d bytes omitted) …\n%s", s[:headEnd], omitted, s[tailStart:])
}
