export type AgentLogFormat = 'structured' | 'plain'

export type AgentToolStatus = 'running' | 'done' | 'error'

export type AgentToolCategory = 'read' | 'search' | 'edit' | 'command' | 'other'

export type AgentLogItem =
  | { kind: 'message'; id: string; text: string; streaming?: boolean }
  | { kind: 'thinking'; id: string; text: string; streaming?: boolean }
  | {
      kind: 'tool'
      id: string
      callId: string
      name: string
      category: AgentToolCategory
      summary?: string
      args?: unknown
      output?: string
      status: AgentToolStatus
    }
  | { kind: 'status'; id: string; label: string; detail?: string }
  | { kind: 'error'; id: string; message: string }
  | { kind: 'raw'; id: string; text: string }

export interface AgentLogUsage {
  inputTokens?: number
  outputTokens?: number
  cacheReadTokens?: number
  cacheWriteTokens?: number
  totalTokens?: number
  costUsd?: number
  durationMs?: number
}

export interface ParsedAgentLog {
  format: AgentLogFormat
  truncatedHead: boolean
  ignoredEvents: number
  items: AgentLogItem[]
  usage?: AgentLogUsage
}

export function classifyTool(name: string): AgentToolCategory {
  const lower = name.toLowerCase()
  if (/(bash|shell|exec|command|terminal|^run\b)/.test(lower)) return 'command'
  if (/(edit|write|patch|replace|file_change|notebook_edit)/.test(lower)) return 'edit'
  if (/(grep|glob|find|search|ripgrep|fetch|web_)/.test(lower)) return 'search'
  if (/(read|view|cat|list_dir|^ls$)/.test(lower)) return 'read'
  return 'other'
}

type JsonObject = Record<string, unknown>

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined
}

function asNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined
}

function extractTextFromContent(content: unknown): string {
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  const parts: string[] = []
  for (const block of content) {
    if (typeof block === 'string') {
      parts.push(block)
      continue
    }
    if (!isObject(block)) continue
    if (block.type === 'text' && typeof block.text === 'string') {
      parts.push(block.text)
    } else if (typeof block.output === 'string') {
      parts.push(block.output)
    }
  }
  return parts.join('\n')
}

function extractThinkingFromContent(content: unknown): string {
  if (!Array.isArray(content)) return ''
  const parts: string[] = []
  for (const block of content) {
    if (!isObject(block)) continue
    if (block.type === 'thinking') {
      const text = asString(block.thinking) ?? asString(block.text)
      if (text) parts.push(text)
    }
  }
  return parts.join('\n')
}

function truncateLine(text: string, max = 120): string {
  const single = text.replace(/\s+/g, ' ').trim()
  if (single.length <= max) return single
  return `${single.slice(0, max - 1)}…`
}

export function summarizeToolArgs(name: string, args: unknown): string | undefined {
  if (typeof args === 'string') {
    const trimmed = args.trim()
    return trimmed ? truncateLine(trimmed) : undefined
  }
  if (!isObject(args)) return undefined

  const lower = name.toLowerCase()
  const command = asString(args.command) ?? asString(args.cmd)
  if (command && (lower.includes('bash') || lower.includes('shell') || lower.includes('exec') || lower.includes('command'))) {
    return truncateLine(command)
  }

  const filePath = asString(args.path) ?? asString(args.file_path) ?? asString(args.filePath) ?? asString(args.filename)
  const pattern = asString(args.pattern) ?? asString(args.query) ?? asString(args.glob)
  if (pattern && filePath) return truncateLine(`${pattern} in ${filePath}`)
  if (pattern) return truncateLine(pattern)
  if (filePath) return truncateLine(filePath)
  if (command) return truncateLine(command)

  const url = asString(args.url)
  if (url) return truncateLine(url)

  for (const val of Object.values(args)) {
    if (typeof val === 'string' && val.trim()) {
      return truncateLine(val)
    }
  }
  return undefined
}

function formatToolOutput(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined
  if (typeof value === 'string') return value
  if (isObject(value)) {
    const fromContent = extractTextFromContent(value.content)
    if (fromContent) return fromContent
    if (typeof value.output === 'string') return value.output
    if (typeof value.text === 'string') return value.text
  }
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value)
  }
}

export function parseAgentLog(raw: string): ParsedAgentLog {
  if (!raw || !raw.trim()) {
    return { format: 'plain', truncatedHead: false, ignoredEvents: 0, items: [] }
  }

  const lines = raw.split(/\r?\n/)
  const items: AgentLogItem[] = []
  const toolByCallId = new Map<string, Extract<AgentLogItem, { kind: 'tool' }>>()
  const codexItemMap = new Map<string, AgentLogItem>()
  const usage: AgentLogUsage = {}
  let hasUsage = false
  let structuredCount = 0
  let ignoredEvents = 0
  let truncatedHead = false
  let nextId = 1
  const genId = (prefix: string) => `${prefix}-${nextId++}`

  const finishStreaming = () => {
    for (let i = items.length - 1; i >= 0; i--) {
      const it = items[i]!
      if ((it.kind === 'message' || it.kind === 'thinking') && it.streaming) {
        it.streaming = false
      }
    }
  }

  const appendText = (kind: 'message' | 'thinking', delta: string) => {
    if (!delta) return
    const last = items[items.length - 1]
    if (last && last.kind === kind && last.streaming) {
      last.text += delta
      return
    }
    items.push({ kind, id: genId(kind), text: delta, streaming: true })
  }

  const setFinalText = (kind: 'message' | 'thinking', text: string) => {
    const trimmed = text.trim()
    if (!trimmed) return
    for (let i = items.length - 1; i >= 0; i--) {
      const it = items[i]!
      if (it.kind === kind && it.streaming) {
        it.text = trimmed
        it.streaming = false
        return
      }
      if (it.kind === 'tool') break
    }
    const last = items[items.length - 1]
    if (last && last.kind === kind && last.text.trim() === trimmed) return
    items.push({ kind, id: genId(kind), text: trimmed, streaming: false })
  }

  const upsertTool = (patch: {
    callId: string
    name?: string
    summary?: string
    args?: unknown
    output?: string
    status?: AgentToolStatus
  }) => {
    finishStreaming()
    const existing = toolByCallId.get(patch.callId)
    if (existing) {
      if (patch.name) {
        existing.name = patch.name
        existing.category = classifyTool(patch.name)
      }
      if (patch.args !== undefined) existing.args = patch.args
      if (patch.summary !== undefined) existing.summary = patch.summary
      else if (patch.args !== undefined && !existing.summary) {
        existing.summary = summarizeToolArgs(existing.name, patch.args)
      }
      if (patch.output !== undefined) existing.output = patch.output
      if (patch.status) existing.status = patch.status
      return existing
    }
    const name = patch.name || 'tool'
    const item: Extract<AgentLogItem, { kind: 'tool' }> = {
      kind: 'tool',
      id: genId('tool'),
      callId: patch.callId,
      name,
      category: classifyTool(name),
      summary: patch.summary ?? summarizeToolArgs(name, patch.args),
      args: patch.args,
      output: patch.output,
      status: patch.status ?? 'running',
    }
    toolByCallId.set(patch.callId, item)
    items.push(item)
    return item
  }

  const pushRaw = (line: string) => {
    const last = items[items.length - 1]
    if (last && last.kind === 'raw') {
      last.text += `\n${line}`
      return
    }
    items.push({ kind: 'raw', id: genId('raw'), text: line })
  }

  const pushError = (message: string) => {
    const trimmed = message.trim()
    if (!trimmed) return
    finishStreaming()
    items.push({ kind: 'error', id: genId('err'), message: trimmed })
  }

  const pushStatus = (label: string, detail?: string) => {
    items.push({ kind: 'status', id: genId('status'), label, detail })
  }

  const addUsage = (delta: AgentLogUsage) => {
    if (delta.inputTokens !== undefined) {
      usage.inputTokens = (usage.inputTokens ?? 0) + delta.inputTokens
      hasUsage = true
    }
    if (delta.outputTokens !== undefined) {
      usage.outputTokens = (usage.outputTokens ?? 0) + delta.outputTokens
      hasUsage = true
    }
    if (delta.cacheReadTokens !== undefined) {
      usage.cacheReadTokens = (usage.cacheReadTokens ?? 0) + delta.cacheReadTokens
      hasUsage = true
    }
    if (delta.cacheWriteTokens !== undefined) {
      usage.cacheWriteTokens = (usage.cacheWriteTokens ?? 0) + delta.cacheWriteTokens
      hasUsage = true
    }
    if (delta.totalTokens !== undefined) {
      usage.totalTokens = (usage.totalTokens ?? 0) + delta.totalTokens
      hasUsage = true
    }
    if (delta.costUsd !== undefined) {
      usage.costUsd = (usage.costUsd ?? 0) + delta.costUsd
      hasUsage = true
    }
    if (delta.durationMs !== undefined) {
      usage.durationMs = delta.durationMs
      hasUsage = true
    }
  }

  let firstNonEmptyIndex = -1
  for (let i = 0; i < lines.length; i++) {
    if (lines[i]!.trim() !== '') {
      firstNonEmptyIndex = i
      break
    }
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.trim()
    if (!line) continue

    let obj: JsonObject | null = null
    if (line.startsWith('{') && line.endsWith('}')) {
      try {
        const parsed: unknown = JSON.parse(line)
        if (isObject(parsed) && typeof parsed.type === 'string') {
          obj = parsed
        }
      } catch {
        obj = null
      }
    }

    if (!obj) {
      // A 64KB tail buffer can slice right through the first JSONL line; flag it if later lines are JSONL.
      if (i === firstNonEmptyIndex) {
        truncatedHead = true
      }
      pushRaw(line)
      continue
    }

    structuredCount++
    const type = obj.type as string

    switch (type) {
      // --- Pi Coding Agent (--mode json) ---
      case 'agent_start':
        pushStatus('Agent started')
        break

      case 'turn_start':
      case 'turn_end':
      case 'message_start':
      case 'session':
        break

      case 'message_update': {
        const ame = isObject(obj.assistantMessageEvent) ? obj.assistantMessageEvent : null
        if (!ame) break
        const ameType = asString(ame.type)
        if (ameType === 'text_delta') {
          const delta = asString(ame.delta)
          if (delta) appendText('message', delta)
        } else if (ameType === 'thinking_delta') {
          const delta = asString(ame.delta)
          if (delta) appendText('thinking', delta)
        } else if (ameType === 'toolcall_end' && isObject(ame.toolCall)) {
          const tc = ame.toolCall
          const callId = asString(tc.id) ?? genId('call')
          const name = asString(tc.name) ?? 'tool'
          upsertTool({ callId, name, args: tc.arguments, status: 'running' })
        } else if (ameType === 'error') {
          const msg = asString(ame.reason) ?? asString(ame.error) ?? 'Agent error'
          pushError(msg)
        }
        break
      }

      case 'message_end': {
        const msg = isObject(obj.message) ? obj.message : null
        if (!msg) break
        const role = asString(msg.role)
        if (role === 'assistant') {
          const thinking = extractThinkingFromContent(msg.content)
          if (thinking) setFinalText('thinking', thinking)
          const text = extractTextFromContent(msg.content)
          if (text) setFinalText('message', text)
          finishStreaming()

          if (Array.isArray(msg.content)) {
            for (const block of msg.content) {
              if (isObject(block) && block.type === 'toolCall') {
                const callId = asString(block.id) ?? genId('call')
                const name = asString(block.name) ?? 'tool'
                if (!toolByCallId.has(callId)) {
                  upsertTool({ callId, name, args: block.arguments, status: 'running' })
                }
              }
            }
          }

          if (isObject(msg.usage)) {
            const costObj = isObject(msg.usage.cost) ? msg.usage.cost : null
            addUsage({
              inputTokens: asNumber(msg.usage.input),
              outputTokens: asNumber(msg.usage.output),
              cacheReadTokens: asNumber(msg.usage.cacheRead),
              cacheWriteTokens: asNumber(msg.usage.cacheWrite),
              totalTokens: asNumber(msg.usage.totalTokens),
              costUsd: costObj ? asNumber(costObj.total) : undefined,
            })
          }
          if (msg.stopReason === 'error' && asString(msg.errorMessage)) {
            pushError(asString(msg.errorMessage)!)
          }
        } else if (role === 'toolResult') {
          const callId = asString(msg.toolCallId)
          if (callId) {
            upsertTool({
              callId,
              name: asString(msg.toolName),
              output: formatToolOutput(msg.content),
              status: msg.isError === true ? 'error' : 'done',
            })
          }
        }
        break
      }

      case 'tool_execution_start': {
        const callId = asString(obj.toolCallId) ?? genId('call')
        const name = asString(obj.toolName) ?? 'tool'
        upsertTool({ callId, name, args: obj.args, status: 'running' })
        break
      }

      case 'tool_execution_update': {
        const callId = asString(obj.toolCallId)
        if (!callId) break
        upsertTool({
          callId,
          name: asString(obj.toolName),
          args: obj.args,
          output: formatToolOutput(obj.partialResult),
          status: 'running',
        })
        break
      }

      case 'tool_execution_end': {
        const callId = asString(obj.toolCallId) ?? genId('call')
        upsertTool({
          callId,
          name: asString(obj.toolName),
          output: formatToolOutput(obj.result),
          status: obj.isError === true ? 'error' : 'done',
        })
        break
      }

      case 'auto_retry_start': {
        const attempt = asNumber(obj.attempt)
        const maxAttempts = asNumber(obj.maxAttempts)
        const detail = attempt && maxAttempts ? `Attempt ${attempt}/${maxAttempts}` : asString(obj.errorMessage)
        pushStatus('Retrying request', detail)
        break
      }

      case 'auto_compaction_start':
        pushStatus('Compacting context', asString(obj.reason))
        break

      case 'agent_end':
        finishStreaming()
        break

      // --- Claude Code (--output-format stream-json) ---
      case 'system': {
        if (obj.subtype === 'init') {
          pushStatus('Session started', asString(obj.model))
        }
        break
      }

      case 'stream_event': {
        const ev = isObject(obj.event) ? obj.event : null
        if (!ev) break
        if (ev.type === 'content_block_delta' && isObject(ev.delta)) {
          if (ev.delta.type === 'text_delta') {
            const text = asString(ev.delta.text)
            if (text) appendText('message', text)
          } else if (ev.delta.type === 'thinking_delta') {
            const thinking = asString(ev.delta.thinking)
            if (thinking) appendText('thinking', thinking)
          }
        } else if (ev.type === 'content_block_start' && isObject(ev.content_block)) {
          const cb = ev.content_block
          if (cb.type === 'tool_use') {
            upsertTool({
              callId: asString(cb.id) ?? genId('call'),
              name: asString(cb.name) ?? 'tool',
              status: 'running',
            })
          }
        }
        break
      }

      case 'assistant': {
        const msg = isObject(obj.message) ? obj.message : null
        if (!msg || !Array.isArray(msg.content)) break
        for (const block of msg.content) {
          if (!isObject(block)) continue
          if (block.type === 'thinking') {
            const t = asString(block.thinking) ?? asString(block.text)
            if (t) setFinalText('thinking', t)
          } else if (block.type === 'text') {
            const t = asString(block.text)
            if (t) setFinalText('message', t)
          } else if (block.type === 'tool_use') {
            upsertTool({
              callId: asString(block.id) ?? genId('call'),
              name: asString(block.name) ?? 'tool',
              args: block.input,
              status: 'running',
            })
          }
        }
        finishStreaming()
        break
      }

      case 'user': {
        const msg = isObject(obj.message) ? obj.message : null
        if (!msg || !Array.isArray(msg.content)) break
        for (const block of msg.content) {
          if (!isObject(block) || block.type !== 'tool_result') continue
          const callId = asString(block.tool_use_id)
          if (!callId) continue
          upsertTool({
            callId,
            output: formatToolOutput(block.content),
            status: block.is_error === true ? 'error' : 'done',
          })
        }
        break
      }

      // --- Codex CLI (exec --json) ---
      case 'thread.started':
        pushStatus('Session started')
        break

      case 'turn.started':
        break

      case 'item.started':
      case 'item.updated':
      case 'item.completed': {
        const item = isObject(obj.item) ? obj.item : null
        if (!item) break
        const itemId = asString(item.id) ?? genId('codex')
        const itemType = asString(item.type)
        const completed = type === 'item.completed'

        if (itemType === 'agent_message') {
          const text = asString(item.text) ?? ''
          const existing = codexItemMap.get(itemId)
          if (existing && existing.kind === 'message') {
            existing.text = text
            existing.streaming = !completed
          } else if (text) {
            const created: AgentLogItem = { kind: 'message', id: genId('message'), text, streaming: !completed }
            codexItemMap.set(itemId, created)
            items.push(created)
          }
        } else if (itemType === 'reasoning') {
          const text = asString(item.text) ?? ''
          const existing = codexItemMap.get(itemId)
          if (existing && existing.kind === 'thinking') {
            existing.text = text
            existing.streaming = !completed
          } else if (text) {
            const created: AgentLogItem = { kind: 'thinking', id: genId('thinking'), text, streaming: !completed }
            codexItemMap.set(itemId, created)
            items.push(created)
          }
        } else if (itemType === 'command_execution') {
          const exitCode = asNumber(item.exit_code)
          const itemStatus = asString(item.status)
          let status: AgentToolStatus = 'running'
          if (completed || itemStatus === 'completed' || itemStatus === 'failed') {
            status = itemStatus === 'failed' || (exitCode !== undefined && exitCode !== 0) ? 'error' : 'done'
          }
          upsertTool({
            callId: itemId,
            name: 'bash',
            summary: asString(item.command) ? truncateLine(asString(item.command)!) : undefined,
            args: item.command ? { command: item.command } : undefined,
            output: asString(item.aggregated_output),
            status,
          })
        } else if (itemType === 'file_change') {
          const changes = Array.isArray(item.changes) ? item.changes : []
          const paths = changes
            .map((c) => (isObject(c) ? asString(c.path) : undefined))
            .filter((p): p is string => Boolean(p))
          upsertTool({
            callId: itemId,
            name: 'file_change',
            summary: paths.length > 0 ? truncateLine(paths.join(', ')) : undefined,
            args: changes.length > 0 ? changes : undefined,
            status: asString(item.status) === 'failed' ? 'error' : completed ? 'done' : 'running',
          })
        } else if (itemType === 'mcp_tool_call') {
          upsertTool({
            callId: itemId,
            name: asString(item.tool) ?? 'mcp_tool',
            args: item.arguments,
            output: formatToolOutput(item.result ?? item.error),
            status: asString(item.status) === 'failed' || item.error ? 'error' : completed ? 'done' : 'running',
          })
        } else if (itemType === 'error') {
          pushError(asString(item.message) ?? 'Agent error')
        }
        break
      }

      case 'turn.completed': {
        finishStreaming()
        if (isObject(obj.usage)) {
          const inputTokens = asNumber(obj.usage.input_tokens)
          const outputTokens = asNumber(obj.usage.output_tokens)
          addUsage({
            inputTokens,
            outputTokens,
            cacheReadTokens: asNumber(obj.usage.cached_input_tokens),
            totalTokens:
              inputTokens !== undefined || outputTokens !== undefined
                ? (inputTokens ?? 0) + (outputTokens ?? 0)
                : undefined,
          })
        }
        break
      }

      case 'turn.failed': {
        const errObj = isObject(obj.error) ? obj.error : null
        pushError(asString(errObj?.message) ?? asString(obj.message) ?? 'Turn failed')
        break
      }

      // --- OpenCode (run --format json) & Gemini CLI (--output-format stream-json) ---
      case 'step_start':
        break

      case 'step_finish': {
        finishStreaming()
        const part = isObject(obj.part) ? obj.part : null
        if (part) {
          const tokens = isObject(part.tokens) ? part.tokens : null
          const cache = tokens && isObject(tokens.cache) ? tokens.cache : null
          addUsage({
            inputTokens: tokens ? asNumber(tokens.input) : undefined,
            outputTokens: tokens ? asNumber(tokens.output) : undefined,
            cacheReadTokens: cache ? asNumber(cache.read) : undefined,
            cacheWriteTokens: cache ? asNumber(cache.write) : undefined,
            costUsd: asNumber(part.cost),
          })
        }
        break
      }

      case 'text': {
        const part = isObject(obj.part) ? obj.part : null
        const txt = (part ? asString(part.text) : undefined) ?? asString(obj.text)
        if (txt) setFinalText('message', txt)
        break
      }

      case 'reasoning': {
        const part = isObject(obj.part) ? obj.part : null
        const txt = (part ? asString(part.text) : undefined) ?? asString(obj.text)
        if (txt) setFinalText('thinking', txt)
        break
      }

      case 'init':
        pushStatus('Session started', asString(obj.model))
        break

      case 'message': {
        const role = asString(obj.role)
        if (role === 'assistant') {
          const content = asString(obj.content)
          if (content) appendText('message', content)
        }
        break
      }

      case 'tool_use': {
        // OpenCode nests tool info inside `part`; Gemini puts it at top level.
        if (isObject(obj.part)) {
          const part = obj.part
          const state = isObject(part.state) ? part.state : null
          const callId = asString(part.callID) ?? asString(part.id) ?? genId('call')
          const name = asString(part.tool) ?? 'tool'
          const st = state ? asString(state.status) : undefined
          const status: AgentToolStatus =
            st === 'error' ? 'error' : st === 'completed' ? 'done' : 'running'
          upsertTool({
            callId,
            name,
            summary: (state ? asString(state.title) : undefined) ?? summarizeToolArgs(name, state?.input),
            args: state?.input,
            output: formatToolOutput(state?.output ?? state?.error),
            status,
          })
        } else {
          const callId = asString(obj.callId) ?? asString(obj.tool_id) ?? genId('call')
          const name = asString(obj.tool) ?? asString(obj.tool_name) ?? 'tool'
          const args = obj.arguments ?? obj.parameters
          upsertTool({ callId, name, args, status: 'running' })
        }
        break
      }

      case 'tool_result': {
        const callId = asString(obj.callId) ?? asString(obj.tool_id) ?? genId('call')
        const hasErr = Boolean(obj.error) || obj.status === 'error'
        upsertTool({
          callId,
          output: formatToolOutput(obj.output ?? obj.error),
          status: hasErr ? 'error' : 'done',
        })
        break
      }

      case 'result': {
        finishStreaming()
        // Claude result
        if (isObject(obj.usage)) {
          const inputTokens = asNumber(obj.usage.input_tokens)
          const outputTokens = asNumber(obj.usage.output_tokens)
          const cacheReadTokens = asNumber(obj.usage.cache_read_input_tokens)
          const cacheWriteTokens = asNumber(obj.usage.cache_creation_input_tokens)
          const hasAnyToken =
            inputTokens !== undefined ||
            outputTokens !== undefined ||
            cacheReadTokens !== undefined ||
            cacheWriteTokens !== undefined
          addUsage({
            inputTokens,
            outputTokens,
            cacheReadTokens,
            cacheWriteTokens,
            totalTokens: hasAnyToken
              ? (inputTokens ?? 0) + (outputTokens ?? 0) + (cacheReadTokens ?? 0) + (cacheWriteTokens ?? 0)
              : undefined,
            costUsd: asNumber(obj.total_cost_usd),
            durationMs: asNumber(obj.duration_ms),
          })
        } else if (asNumber(obj.total_cost_usd) !== undefined || asNumber(obj.duration_ms) !== undefined) {
          addUsage({
            costUsd: asNumber(obj.total_cost_usd),
            durationMs: asNumber(obj.duration_ms),
          })
        }
        // Gemini stats
        if (isObject(obj.stats)) {
          addUsage({
            inputTokens: asNumber(obj.stats.promptTokens) ?? asNumber(obj.stats.input_tokens),
            outputTokens: asNumber(obj.stats.responseTokens) ?? asNumber(obj.stats.output_tokens),
            cacheReadTokens:
              asNumber(obj.stats.cached) ??
              asNumber(obj.stats.cachedTokens) ??
              asNumber(obj.stats.cache_read_input_tokens),
            totalTokens: asNumber(obj.stats.totalTokens) ?? asNumber(obj.stats.total_tokens),
            durationMs: asNumber(obj.stats.latencyMs) ?? asNumber(obj.stats.duration_ms),
          })
        }

        if (obj.is_error === true || obj.status === 'error') {
          const errObj = isObject(obj.error) ? obj.error : null
          pushError(asString(errObj?.message) ?? asString(obj.result) ?? 'Agent execution failed')
        } else {
          const finalResp = asString(obj.result) ?? asString(obj.response)
          const hasMessage = items.some((it) => it.kind === 'message')
          if (finalResp && !hasMessage) {
            setFinalText('message', finalResp)
          }
        }
        break
      }

      case 'error': {
        const errObj = isObject(obj.error) ? obj.error : null
        const msg = asString(errObj?.message) ?? asString(obj.message) ?? asString(obj.error) ?? 'Agent error'
        pushError(msg)
        break
      }

      // --- Warden worker lifecycle stages ---
      case 'warden_stage': {
        finishStreaming()
        pushStatus(asString(obj.label) ?? 'Stage', asString(obj.detail))
        break
      }

      default:
        // Unknown structured JSONL events stay accessible in the Raw view without cluttering the activity timeline.
        ignoredEvents++
        break
    }
  }

  if (structuredCount === 0) {
    return { format: 'plain', truncatedHead: false, ignoredEvents: 0, items: [] }
  }

  // Drop the leading truncated JSON fragment if we confirmed the rest of the stream is structured JSONL.
  if (truncatedHead && items[0]?.kind === 'raw') {
    const firstRawLines = items[0].text.split('\n')
    if (firstRawLines.length === 1) {
      items.shift()
    } else {
      items[0].text = firstRawLines.slice(1).join('\n')
    }
  } else {
    truncatedHead = false
  }

  return {
    format: 'structured',
    truncatedHead,
    ignoredEvents,
    items,
    usage: hasUsage ? usage : undefined,
  }
}
