package worker

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"sync"

	"warden/api/internal/remediation"
)

const maxTelemetryLineBytes = 1024 * 1024

// RunTelemetry holds the effective model and token/cost usage extracted from the raw CLI stream.
type RunTelemetry struct {
	Model string
	Usage *remediation.RunUsage
}

type usageAccumulator struct {
	hasInput      bool
	input         int64
	hasOutput     bool
	output        int64
	hasCacheRead  bool
	cacheRead     int64
	hasCacheWrite bool
	cacheWrite    int64
	hasTotal      bool
	total         int64
	hasCost       bool
	costUSD       float64
}

func (a *usageAccumulator) addInput(n int64) {
	a.input += n
	a.hasInput = true
}

func (a *usageAccumulator) addOutput(n int64) {
	a.output += n
	a.hasOutput = true
}

func (a *usageAccumulator) addCacheRead(n int64) {
	a.cacheRead += n
	a.hasCacheRead = true
}

func (a *usageAccumulator) addCacheWrite(n int64) {
	a.cacheWrite += n
	a.hasCacheWrite = true
}

func (a *usageAccumulator) addTotal(n int64) {
	a.total += n
	a.hasTotal = true
}

func (a *usageAccumulator) addCost(v float64) {
	a.costUSD += v
	a.hasCost = true
}

func (a *usageAccumulator) empty() bool {
	return !a.hasInput && !a.hasOutput && !a.hasCacheRead && !a.hasCacheWrite && !a.hasTotal && !a.hasCost
}

func (a *usageAccumulator) toRunUsage() *remediation.RunUsage {
	if a.empty() {
		return nil
	}
	u := &remediation.RunUsage{}
	if a.hasInput {
		v := a.input
		u.InputTokens = &v
	}
	if a.hasOutput {
		v := a.output
		u.OutputTokens = &v
	}
	if a.hasCacheRead {
		v := a.cacheRead
		u.CacheReadTokens = &v
	}
	if a.hasCacheWrite {
		v := a.cacheWrite
		u.CacheWriteTokens = &v
	}
	if a.hasTotal {
		v := a.total
		u.TotalTokens = &v
	}
	if a.hasCost {
		v := a.costUSD
		u.CostUSD = &v
	}
	return u
}

// TelemetryCollector scans raw agent stdout/stderr JSONL lines incrementally to capture the
// effective model, token counts, and CLI-reported USD cost before log compaction or size caps.
type TelemetryCollector struct {
	mu          sync.Mutex
	partial     bytes.Buffer
	discardLine bool

	model          string
	modelExplicit  bool
	authoritative  usageAccumulator
	incremental    usageAccumulator
	claudeFallback usageAccumulator
}

func NewTelemetryCollector() *TelemetryCollector {
	return &TelemetryCollector{}
}

func (c *TelemetryCollector) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	start := 0
	for i, b := range p {
		if b == '\n' {
			if !c.discardLine {
				c.appendPartialLocked(p[start:i])
				if !c.discardLine {
					c.ingestLineLocked(c.partial.String())
				}
			}
			c.partial.Reset()
			c.discardLine = false
			start = i + 1
		}
	}
	if start < len(p) && !c.discardLine {
		c.appendPartialLocked(p[start:])
	}
	return len(p), nil
}

func (c *TelemetryCollector) appendPartialLocked(chunk []byte) {
	if c.partial.Len()+len(chunk) > maxTelemetryLineBytes {
		c.partial.Reset()
		c.discardLine = true
		return
	}
	c.partial.Write(chunk)
}

// Flush processes any trailing partial line without a newline.
func (c *TelemetryCollector) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.discardLine && c.partial.Len() > 0 {
		c.ingestLineLocked(c.partial.String())
	}
	c.partial.Reset()
	c.discardLine = false
}

// Result returns the aggregated model and usage captured from the stream.
func (c *TelemetryCollector) Result() RunTelemetry {
	c.mu.Lock()
	defer c.mu.Unlock()

	var usage *remediation.RunUsage
	switch {
	case !c.authoritative.empty():
		usage = c.authoritative.toRunUsage()
	case !c.incremental.empty():
		usage = c.incremental.toRunUsage()
	case !c.claudeFallback.empty():
		usage = c.claudeFallback.toRunUsage()
	}

	return RunTelemetry{
		Model: c.model,
		Usage: usage,
	}
}

func (c *TelemetryCollector) setModelLocked(model string, explicit bool) {
	trimmed := strings.TrimSpace(model)
	if trimmed == "" {
		return
	}
	if explicit || !c.modelExplicit {
		c.model = trimmed
		if explicit {
			c.modelExplicit = true
		}
	}
}

func (c *TelemetryCollector) ingestLineLocked(raw string) {
	line := strings.TrimSpace(raw)
	if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
		return
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		return
	}
	typ, _ := obj["type"].(string)
	if typ == "" {
		return
	}

	switch typ {
	// Claude Code: {"type":"system","subtype":"init","model":"claude-sonnet-4-6"}
	case "system":
		if sub, _ := obj["subtype"].(string); sub == "init" {
			if m, _ := obj["model"].(string); m != "" {
				c.setModelLocked(m, true)
			}
		}

	// Gemini CLI: {"type":"init","model":"gemini-2.5-pro"}
	case "init":
		if m, _ := obj["model"].(string); m != "" {
			c.setModelLocked(m, true)
		}

	// Codex CLI session start (capture model if emitted)
	case "thread.started", "turn.started":
		if m, _ := obj["model"].(string); m != "" {
			c.setModelLocked(m, true)
		}

	// Claude Code per-assistant-message fallback (overridden by cumulative `result` when present)
	case "assistant":
		msg, ok := obj["message"].(map[string]any)
		if !ok {
			return
		}
		if m, _ := msg["model"].(string); m != "" {
			c.setModelLocked(m, false)
		}
		if u, ok := msg["usage"].(map[string]any); ok {
			addAnthropicUsage(&c.claudeFallback, u)
		}

	// Claude Code & Gemini CLI final summary event (cumulative for the whole run)
	case "result":
		var res usageAccumulator
		if u, ok := obj["usage"].(map[string]any); ok {
			addAnthropicUsage(&res, u)
		}
		if cost, ok := nonNegFloat(obj["total_cost_usd"]); ok {
			res.addCost(cost)
		}
		if stats, ok := obj["stats"].(map[string]any); ok {
			addGeminiStats(&res, stats)
		}
		if !res.empty() {
			c.authoritative = res
		}

	// Pi Coding Agent: per-assistant-message usage & cost
	case "message_end":
		msg, ok := obj["message"].(map[string]any)
		if !ok {
			return
		}
		if role, _ := msg["role"].(string); role != "assistant" {
			return
		}
		if m, _ := msg["model"].(string); m != "" {
			c.setModelLocked(m, true)
		}
		u, ok := msg["usage"].(map[string]any)
		if !ok {
			return
		}
		var stepTotal int64
		var hasAnyToken bool
		if n, ok := nonNegInt(u["input"]); ok {
			c.incremental.addInput(n)
			stepTotal += n
			hasAnyToken = true
		}
		if n, ok := nonNegInt(u["output"]); ok {
			c.incremental.addOutput(n)
			stepTotal += n
			hasAnyToken = true
		}
		if n, ok := nonNegInt(u["cacheRead"]); ok {
			c.incremental.addCacheRead(n)
			stepTotal += n
			hasAnyToken = true
		}
		if n, ok := nonNegInt(u["cacheWrite"]); ok {
			c.incremental.addCacheWrite(n)
			stepTotal += n
			hasAnyToken = true
		}
		if n, ok := nonNegInt(u["totalTokens"]); ok {
			c.incremental.addTotal(n)
		} else if hasAnyToken {
			c.incremental.addTotal(stepTotal)
		}
		if costObj, ok := u["cost"].(map[string]any); ok {
			if cost, ok := nonNegFloat(costObj["total"]); ok {
				c.incremental.addCost(cost)
			}
		}

	// Codex CLI: per-turn token usage (input_tokens already includes cached_input_tokens)
	case "turn.completed":
		u, ok := obj["usage"].(map[string]any)
		if !ok {
			return
		}
		var stepTotal int64
		var hasAnyToken bool
		if n, ok := nonNegInt(u["input_tokens"]); ok {
			c.incremental.addInput(n)
			stepTotal += n
			hasAnyToken = true
		}
		if n, ok := nonNegInt(u["cached_input_tokens"]); ok {
			c.incremental.addCacheRead(n)
		}
		if n, ok := nonNegInt(u["output_tokens"]); ok {
			c.incremental.addOutput(n)
			stepTotal += n
			hasAnyToken = true
		}
		if hasAnyToken {
			c.incremental.addTotal(stepTotal)
		}

	// OpenCode: per-step tokens and cost
	case "step_finish":
		if m, _ := obj["model"].(string); m != "" {
			c.setModelLocked(m, false)
		}
		part, ok := obj["part"].(map[string]any)
		if !ok {
			return
		}
		if m, _ := part["model"].(string); m != "" {
			c.setModelLocked(m, true)
		}
		if tokens, ok := part["tokens"].(map[string]any); ok {
			var stepTotal int64
			var hasAnyToken bool
			if n, ok := nonNegInt(tokens["input"]); ok {
				c.incremental.addInput(n)
				stepTotal += n
				hasAnyToken = true
			}
			if n, ok := nonNegInt(tokens["output"]); ok {
				c.incremental.addOutput(n)
				stepTotal += n
				hasAnyToken = true
			}
			if n, ok := nonNegInt(tokens["reasoning"]); ok {
				stepTotal += n
				hasAnyToken = true
			}
			if cache, ok := tokens["cache"].(map[string]any); ok {
				if n, ok := nonNegInt(cache["read"]); ok {
					c.incremental.addCacheRead(n)
					stepTotal += n
					hasAnyToken = true
				}
				if n, ok := nonNegInt(cache["write"]); ok {
					c.incremental.addCacheWrite(n)
					stepTotal += n
					hasAnyToken = true
				}
			}
			if n, ok := nonNegInt(tokens["total"]); ok {
				c.incremental.addTotal(n)
			} else if hasAnyToken {
				c.incremental.addTotal(stepTotal)
			}
		}
		if cost, ok := nonNegFloat(part["cost"]); ok {
			c.incremental.addCost(cost)
		}
	}
}

func addAnthropicUsage(acc *usageAccumulator, u map[string]any) {
	var total int64
	var hasAny bool
	if n, ok := nonNegInt(u["input_tokens"]); ok {
		acc.addInput(n)
		total += n
		hasAny = true
	}
	if n, ok := nonNegInt(u["output_tokens"]); ok {
		acc.addOutput(n)
		total += n
		hasAny = true
	}
	if n, ok := nonNegInt(u["cache_read_input_tokens"]); ok {
		acc.addCacheRead(n)
		total += n
		hasAny = true
	}
	if n, ok := nonNegInt(u["cache_creation_input_tokens"]); ok {
		acc.addCacheWrite(n)
		total += n
		hasAny = true
	}
	if hasAny {
		acc.addTotal(total)
	}
}

func addGeminiStats(acc *usageAccumulator, stats map[string]any) {
	var total int64
	var hasAny bool
	if n, ok := firstNonNegInt(stats, "promptTokens", "input_tokens"); ok {
		acc.addInput(n)
		total += n
		hasAny = true
	}
	if n, ok := firstNonNegInt(stats, "responseTokens", "output_tokens"); ok {
		acc.addOutput(n)
		total += n
		hasAny = true
	}
	if n, ok := firstNonNegInt(stats, "cached", "cachedTokens", "cache_read_input_tokens"); ok {
		acc.addCacheRead(n)
	}
	if n, ok := firstNonNegInt(stats, "totalTokens", "total_tokens"); ok {
		acc.addTotal(n)
	} else if hasAny {
		acc.addTotal(total)
	}
}

func firstNonNegInt(m map[string]any, keys ...string) (int64, bool) {
	for _, k := range keys {
		if n, ok := nonNegInt(m[k]); ok {
			return n, true
		}
	}
	return 0, false
}

func nonNegInt(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, false
	}
	return int64(math.Round(f)), true
}

func nonNegFloat(v any) (float64, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, false
	}
	return f, true
}
