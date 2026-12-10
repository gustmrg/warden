import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseAgentLog, summarizeToolArgs } from '../src/lib/agent-log-parser.ts'

describe('parseAgentLog', () => {
  it('returns plain format for non-JSON output', () => {
    const parsed = parseAgentLog('Installing dependencies...\nRunning tests...\nDone.')
    assert.equal(parsed.format, 'plain')
    assert.equal(parsed.truncatedHead, false)
    assert.deepEqual(parsed.items, [])
  })

  it('parses Pi Coding Agent JSONL streaming deltas, tool calls, and usage', () => {
    const log = [
      JSON.stringify({ type: 'agent_start' }),
      JSON.stringify({ type: 'turn_start' }),
      JSON.stringify({ type: 'message_start', message: { role: 'assistant' } }),
      JSON.stringify({ type: 'message_update', assistantMessageEvent: { type: 'thinking_delta', delta: 'Check ' } }),
      JSON.stringify({ type: 'message_update', assistantMessageEvent: { type: 'thinking_delta', delta: 'package.json' } }),
      JSON.stringify({ type: 'message_update', assistantMessageEvent: { type: 'text_delta', delta: 'Updating ' } }),
      JSON.stringify({ type: 'message_update', assistantMessageEvent: { type: 'text_delta', delta: 'dependency.' } }),
      JSON.stringify({
        type: 'tool_execution_start',
        toolCallId: 'call_1',
        toolName: 'bash',
        args: { command: 'pnpm test' },
      }),
      JSON.stringify({
        type: 'tool_execution_end',
        toolCallId: 'call_1',
        toolName: 'bash',
        result: { content: [{ type: 'text', text: 'All 12 tests passed' }] },
        isError: false,
      }),
      JSON.stringify({
        type: 'message_end',
        message: {
          role: 'assistant',
          content: [{ type: 'text', text: 'Updated dependency and verified tests.' }],
          usage: { input: 1200, output: 300, totalTokens: 1500, cost: { total: 0.012 } },
        },
      }),
      JSON.stringify({ type: 'agent_end' }),
    ].join('\n')

    const parsed = parseAgentLog(log)
    assert.equal(parsed.format, 'structured')
    assert.equal(parsed.truncatedHead, false)

    const thinking = parsed.items.find((i) => i.kind === 'thinking')
    assert.ok(thinking && thinking.kind === 'thinking')
    assert.equal(thinking.text, 'Check package.json')
    assert.equal(thinking.streaming, false)

    const tool = parsed.items.find((i) => i.kind === 'tool')
    assert.ok(tool && tool.kind === 'tool')
    assert.equal(tool.name, 'bash')
    assert.equal(tool.summary, 'pnpm test')
    assert.equal(tool.status, 'done')
    assert.equal(tool.output, 'All 12 tests passed')

    const messages = parsed.items.filter((i) => i.kind === 'message')
    assert.equal(messages.length, 2)
    assert.equal(messages[0]!.text, 'Updating dependency.')
    assert.equal(messages[1]!.text, 'Updated dependency and verified tests.')

    assert.equal(parsed.usage?.inputTokens, 1200)
    assert.equal(parsed.usage?.outputTokens, 300)
    assert.equal(parsed.usage?.costUsd, 0.012)
  })

  it('parses Claude Code stream-json with partial deltas and tool results', () => {
    const log = [
      JSON.stringify({ type: 'system', subtype: 'init', model: 'claude-sonnet-4-6' }),
      JSON.stringify({
        type: 'stream_event',
        event: { type: 'content_block_delta', delta: { type: 'text_delta', text: 'Reading manifest' } },
      }),
      JSON.stringify({
        type: 'assistant',
        message: {
          content: [
            { type: 'text', text: 'Reading manifest' },
            { type: 'tool_use', id: 'tu_1', name: 'Read', input: { file_path: 'go.mod' } },
          ],
        },
      }),
      JSON.stringify({
        type: 'user',
        message: {
          content: [{ type: 'tool_result', tool_use_id: 'tu_1', content: 'module example.com/app', is_error: false }],
        },
      }),
      JSON.stringify({
        type: 'result',
        total_cost_usd: 0.045,
        duration_ms: 8200,
        usage: {
          input_tokens: 2000,
          output_tokens: 450,
          cache_read_input_tokens: 3000,
          cache_creation_input_tokens: 200,
        },
        result: 'Reading manifest',
      }),
    ].join('\n')

    const parsed = parseAgentLog(log)
    assert.equal(parsed.format, 'structured')
    const messages = parsed.items.filter((i) => i.kind === 'message')
    assert.equal(messages.length, 1)
    assert.equal(messages[0]!.text, 'Reading manifest')

    const tool = parsed.items.find((i) => i.kind === 'tool')
    assert.ok(tool && tool.kind === 'tool')
    assert.equal(tool.name, 'Read')
    assert.equal(tool.summary, 'go.mod')
    assert.equal(tool.status, 'done')
    assert.equal(tool.output, 'module example.com/app')

    assert.equal(parsed.usage?.cacheReadTokens, 3000)
    assert.equal(parsed.usage?.cacheWriteTokens, 200)
    assert.equal(parsed.usage?.totalTokens, 5650)
    assert.equal(parsed.usage?.costUsd, 0.045)
    assert.equal(parsed.usage?.durationMs, 8200)
  })

  it('parses Codex CLI jsonl command execution and reasoning', () => {
    const log = [
      JSON.stringify({ type: 'thread.started', thread_id: 'th_1' }),
      JSON.stringify({ type: 'item.completed', item: { id: 'r1', type: 'reasoning', text: 'Need to bump axios' } }),
      JSON.stringify({
        type: 'item.started',
        item: { id: 'c1', type: 'command_execution', command: 'npm test', status: 'in_progress' },
      }),
      JSON.stringify({
        type: 'item.completed',
        item: {
          id: 'c1',
          type: 'command_execution',
          command: 'npm test',
          aggregated_output: 'FAIL src/app.test.ts',
          exit_code: 1,
          status: 'completed',
        },
      }),
      JSON.stringify({
        type: 'item.completed',
        item: { id: 'm1', type: 'agent_message', text: 'Fixing the failing test.' },
      }),
      JSON.stringify({ type: 'turn.completed', usage: { input_tokens: 500, output_tokens: 120 } }),
    ].join('\n')

    const parsed = parseAgentLog(log)
    assert.equal(parsed.format, 'structured')
    const tool = parsed.items.find((i) => i.kind === 'tool')
    assert.ok(tool && tool.kind === 'tool')
    assert.equal(tool.status, 'error')
    assert.equal(tool.summary, 'npm test')
    assert.equal(tool.output, 'FAIL src/app.test.ts')
    assert.equal(parsed.usage?.inputTokens, 500)
  })

  it('parses OpenCode and Gemini CLI jsonl events', () => {
    const opencodeLog = [
      JSON.stringify({
        type: 'tool_use',
        part: {
          callID: 'oc_1',
          tool: 'bash',
          state: { status: 'completed', input: { command: 'go test ./...' }, output: 'ok', title: 'Run tests' },
        },
      }),
      JSON.stringify({ type: 'text', part: { type: 'text', text: 'Tests are green.' } }),
    ].join('\n')

    const oc = parseAgentLog(opencodeLog)
    assert.equal(oc.format, 'structured')
    const ocTool = oc.items.find((i) => i.kind === 'tool')
    assert.ok(ocTool && ocTool.kind === 'tool')
    assert.equal(ocTool.summary, 'Run tests')
    assert.equal(ocTool.status, 'done')

    const geminiLog = [
      JSON.stringify({ type: 'init', model: 'gemini-2.5-pro' }),
      JSON.stringify({ type: 'tool_use', callId: 'g1', tool: 'read_file', arguments: { path: 'Cargo.toml' } }),
      JSON.stringify({ type: 'tool_result', callId: 'g1', output: '[package]', error: null }),
      JSON.stringify({ type: 'message', role: 'assistant', content: 'Updated Cargo.toml.' }),
      JSON.stringify({ type: 'result', status: 'success', stats: { totalTokens: 900, latencyMs: 3100 } }),
    ].join('\n')

    const gm = parseAgentLog(geminiLog)
    assert.equal(gm.format, 'structured')
    const gmTool = gm.items.find((i) => i.kind === 'tool')
    assert.ok(gmTool && gmTool.kind === 'tool')
    assert.equal(gmTool.summary, 'Cargo.toml')
    assert.equal(gmTool.status, 'done')
    assert.equal(gm.usage?.totalTokens, 900)
  })

  it('detects and strips a truncated leading JSON fragment from 64KB tail logs', () => {
    const log = [
      'partial_truncated_line_from_buffer_cut"}',
      JSON.stringify({ type: 'message_update', assistantMessageEvent: { type: 'text_delta', delta: 'Resumed cleanly.' } }),
    ].join('\n')

    const parsed = parseAgentLog(log)
    assert.equal(parsed.format, 'structured')
    assert.equal(parsed.truncatedHead, true)
    assert.equal(parsed.items.length, 1)
    assert.equal(parsed.items[0]?.kind, 'message')
  })

  it('summarizes common tool arguments concisely', () => {
    assert.equal(summarizeToolArgs('bash', { command: 'pnpm   build' }), 'pnpm build')
    assert.equal(summarizeToolArgs('grep', { pattern: 'CVE-2026', path: 'api/' }), 'CVE-2026 in api/')
    assert.equal(summarizeToolArgs('read', { file_path: 'web/package.json' }), 'web/package.json')
  })

  it('ignores unknown structured JSONL events without dumping raw JSON into activity while preserving stderr', () => {
    const log = [
      JSON.stringify({ type: 'system', subtype: 'init', model: 'claude-sonnet-4-6' }),
      JSON.stringify({ type: 'rate_limit_event', retryAfterMs: 1000 }),
      JSON.stringify({ type: 'assistant', message: { content: [{ type: 'tool_use', id: 't1', name: 'Read', input: { file_path: 'go.mod' } }] } }),
      'warning: npm deprecated package',
    ].join('\n')

    const parsed = parseAgentLog(log)
    assert.equal(parsed.format, 'structured')
    assert.equal(parsed.ignoredEvents, 1)
    assert.equal(parsed.items.some((i) => i.kind === 'raw' && i.text.includes('rate_limit_event')), false)
    assert.equal(parsed.items.some((i) => i.kind === 'raw' && i.text.includes('npm deprecated')), true)
    const tool = parsed.items.find((i) => i.kind === 'tool')
    assert.ok(tool && tool.kind === 'tool')
    assert.equal(tool.category, 'read')
  })

  it('renders Warden worker stage markers as status dividers', () => {
    const log = [
      JSON.stringify({ type: 'warden_stage', label: 'Prepared workspace', detail: 'warden/fix-lodash → main' }),
      JSON.stringify({ type: 'warden_stage', label: 'Starting coding agent', detail: 'claude · claude-sonnet-4-6' }),
      JSON.stringify({ type: 'warden_stage', label: 'Pull request opened', detail: 'PR #42' }),
    ].join('\n')

    const parsed = parseAgentLog(log)
    assert.equal(parsed.format, 'structured')
    assert.equal(parsed.items.length, 3)
    assert.deepEqual(
      parsed.items.map((it) => (it.kind === 'status' ? [it.label, it.detail] : null)),
      [
        ['Prepared workspace', 'warden/fix-lodash → main'],
        ['Starting coding agent', 'claude · claude-sonnet-4-6'],
        ['Pull request opened', 'PR #42'],
      ],
    )
  })
})
