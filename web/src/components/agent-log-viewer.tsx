import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertCircleIcon,
  ArrowDownIcon,
  BrainIcon,
  CheckCircle2Icon,
  CheckIcon,
  ChevronRightIcon,
  CopyIcon,
  DownloadIcon,
  FileTextIcon,
  PencilIcon,
  SearchIcon,
  TerminalIcon,
  WrenchIcon,
  XCircleIcon,
  XIcon,
} from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Markdown } from '@/components/markdown'
import { RemediationRunReportView } from '@/components/remediation-run-report'
import {
  parseAgentLog,
  type AgentLogItem,
  type AgentToolCategory,
} from '@/lib/agent-log-parser'
import { copyToClipboard } from '@/lib/remediation'
import { formatUsageBreakdown, formatUsageSummary } from '@/lib/remediation-runs'
import { cn } from '@/lib/utils'
import type { RemediationRunReport, RemediationRunUsage } from '@/types/domain'

const MAX_TOOL_OUTPUT_CHARS = 12_000

type ViewTab = 'activity' | 'report' | 'prompt' | 'raw'
type ActivityFilter = 'all' | 'messages' | 'tools' | 'errors'
type ToolItem = Extract<AgentLogItem, { kind: 'tool' }>

type TimelineEntry =
  | { kind: 'item'; item: AgentLogItem }
  | { kind: 'tool-group'; id: string; tools: ToolItem[] }

function formatArgsBlock(args: unknown): string | null {
  if (args === undefined || args === null) return null
  if (typeof args === 'string') return args
  try {
    return JSON.stringify(args, null, 2)
  } catch {
    return String(args)
  }
}

function groupTimelineItems(items: AgentLogItem[]): TimelineEntry[] {
  const entries: TimelineEntry[] = []
  let pendingTools: ToolItem[] = []

  const flushTools = () => {
    if (pendingTools.length === 0) return
    if (pendingTools.length === 1) {
      entries.push({ kind: 'item', item: pendingTools[0]! })
    } else {
      entries.push({
        kind: 'tool-group',
        id: `group-${pendingTools[0]!.id}`,
        tools: pendingTools,
      })
    }
    pendingTools = []
  }

  for (const item of items) {
    if (item.kind === 'tool') {
      pendingTools.push(item)
    } else {
      flushTools()
      entries.push({ kind: 'item', item })
    }
  }
  flushTools()
  return entries
}

function describeToolGroup(tools: ToolItem[]): string {
  const counts: Record<AgentToolCategory, number> = {
    read: 0,
    search: 0,
    edit: 0,
    command: 0,
    other: 0,
  }
  for (const t of tools) counts[t.category]++

  const parts: string[] = []
  if (counts.read) parts.push(`${counts.read} ${counts.read === 1 ? 'read' : 'reads'}`)
  if (counts.search) parts.push(`${counts.search} ${counts.search === 1 ? 'search' : 'searches'}`)
  if (counts.edit) parts.push(`${counts.edit} ${counts.edit === 1 ? 'edit' : 'edits'}`)
  if (counts.command) parts.push(`${counts.command} ${counts.command === 1 ? 'command' : 'commands'}`)
  if (counts.other) parts.push(`${counts.other} ${counts.other === 1 ? 'tool' : 'tools'}`)
  return parts.join(', ')
}

function matchesQuery(item: AgentLogItem, q: string): boolean {
  if (!q) return true
  switch (item.kind) {
    case 'message':
    case 'thinking':
    case 'raw':
      return item.text.toLowerCase().includes(q)
    case 'error':
      return item.message.toLowerCase().includes(q)
    case 'status':
      return item.label.toLowerCase().includes(q) || (item.detail?.toLowerCase().includes(q) ?? false)
    case 'tool': {
      if (item.name.toLowerCase().includes(q)) return true
      if (item.summary?.toLowerCase().includes(q)) return true
      if (item.output?.toLowerCase().includes(q)) return true
      const argsText = formatArgsBlock(item.args)
      return argsText ? argsText.toLowerCase().includes(q) : false
    }
  }
}

function ToolCategoryIcon({ category }: { category: AgentToolCategory }) {
  switch (category) {
    case 'read':
      return <FileTextIcon className="size-3.5 shrink-0 text-muted-foreground" />
    case 'search':
      return <SearchIcon className="size-3.5 shrink-0 text-muted-foreground" />
    case 'edit':
      return <PencilIcon className="size-3.5 shrink-0 text-muted-foreground" />
    case 'command':
      return <TerminalIcon className="size-3.5 shrink-0 text-muted-foreground" />
    default:
      return <WrenchIcon className="size-3.5 shrink-0 text-muted-foreground" />
  }
}

function ToolRow({ item, isActive }: { item: ToolItem; isActive: boolean }) {
  const [copiedOutput, setCopiedOutput] = useState(false)
  const runningNow = item.status === 'running' && isActive
  const argsText = formatArgsBlock(item.args)
  const hasDetails = Boolean(argsText || item.output)
  const truncatedOutput =
    item.output && item.output.length > MAX_TOOL_OUTPUT_CHARS
      ? `${item.output.slice(0, MAX_TOOL_OUTPUT_CHARS)}\n… (${item.output.length - MAX_TOOL_OUTPUT_CHARS} more characters)`
      : item.output

  const statusIcon = runningNow ? (
    <Spinner className="size-3.5 shrink-0 text-primary" />
  ) : item.status === 'error' ? (
    <XCircleIcon className="size-3.5 shrink-0 text-danger-text" />
  ) : item.status === 'done' ? (
    <CheckCircle2Icon className="size-3.5 shrink-0 text-ok-text/85" />
  ) : (
    <ToolCategoryIcon category={item.category} />
  )

  const handleCopyOutput = async () => {
    if (!item.output) return
    await copyToClipboard(item.output)
    setCopiedOutput(true)
    toast.success('Tool output copied')
    window.setTimeout(() => setCopiedOutput(false), 1800)
  }

  if (!hasDetails) {
    return (
      <div className="flex min-w-0 items-center gap-2 rounded-md px-2 py-1 text-xs">
        <span className="size-3.5 shrink-0" aria-hidden="true" />
        {statusIcon}
        <ToolCategoryIcon category={item.category} />
        <span className="shrink-0 font-mono font-medium text-foreground">{item.name}</span>
        {item.summary && (
          <span className="min-w-0 truncate font-mono text-[11.5px] text-muted-foreground" title={item.summary}>
            {item.summary}
          </span>
        )}
      </div>
    )
  }

  return (
    <details open={item.status === 'error'} className="group/tool min-w-0 text-xs">
      <summary
        className={cn(
          'flex min-w-0 cursor-pointer list-none items-center gap-2 rounded-md px-2 py-1 transition-colors select-none hover:bg-hover/70 [&::-webkit-details-marker]:hidden',
          item.status === 'error' && 'bg-danger-soft/50 text-danger-text hover:bg-danger-soft/80',
        )}
      >
        <ChevronRightIcon className="size-3.5 shrink-0 text-muted-foreground transition-transform group-open/tool:rotate-90" />
        {statusIcon}
        <ToolCategoryIcon category={item.category} />
        <span className="shrink-0 font-mono font-medium text-foreground">{item.name}</span>
        {item.summary && (
          <span className="min-w-0 truncate font-mono text-[11.5px] text-muted-foreground" title={item.summary}>
            {item.summary}
          </span>
        )}
      </summary>
      <div className="mt-1 mb-2 ml-5.5 flex min-w-0 flex-col gap-2 border-l-2 border-border pl-3">
        {argsText && (
          <div className="min-w-0">
            <div className="mb-1 text-[11px] font-medium text-muted-foreground">Arguments</div>
            <pre className="max-h-48 overflow-auto rounded-md border bg-code px-3 py-2 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap wrap-anywhere">
              {argsText}
            </pre>
          </div>
        )}
        {truncatedOutput && (
          <div className="min-w-0">
            <div className="mb-1 flex items-center justify-between gap-2">
              <span className="text-[11px] font-medium text-muted-foreground">Output</span>
              <button
                type="button"
                onClick={() => void handleCopyOutput()}
                className="inline-flex cursor-pointer items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-muted-foreground transition-colors hover:bg-hover hover:text-foreground"
              >
                {copiedOutput ? <CheckIcon className="size-3" /> : <CopyIcon className="size-3" />}
                {copiedOutput ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="max-h-72 overflow-auto rounded-md border bg-code px-3 py-2 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap wrap-anywhere">
              {truncatedOutput}
            </pre>
          </div>
        )}
      </div>
    </details>
  )
}

function ToolGroupRow({
  tools,
  isActive,
  forceOpen,
}: {
  tools: ToolItem[]
  isActive: boolean
  forceOpen: boolean
}) {
  const hasRunning = isActive && tools.some((t) => t.status === 'running')
  const errorCount = tools.filter((t) => t.status === 'error').length
  const defaultOpen = forceOpen || hasRunning || errorCount > 0 || tools.length <= 3
  const [open, setOpen] = useState(defaultOpen)
  const isOpen = forceOpen || open

  return (
    <div className="min-w-0">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={isOpen}
        className="flex w-full min-w-0 cursor-pointer items-center gap-2 rounded-md px-2 py-1 text-left text-xs text-muted-foreground transition-colors hover:bg-hover/70 hover:text-foreground"
      >
        <ChevronRightIcon className={cn('size-3.5 shrink-0 transition-transform', isOpen && 'rotate-90')} />
        {hasRunning ? (
          <Spinner className="size-3.5 shrink-0 text-primary" />
        ) : errorCount > 0 ? (
          <XCircleIcon className="size-3.5 shrink-0 text-danger-text" />
        ) : (
          <CheckCircle2Icon className="size-3.5 shrink-0 text-ok-text/85" />
        )}
        <span className="font-medium text-foreground">
          {tools.length} actions
        </span>
        <span className="min-w-0 truncate text-[11.5px] text-muted-foreground">
          · {describeToolGroup(tools)}
          {errorCount > 0 ? ` · ${errorCount} failed` : ''}
        </span>
      </button>

      {isOpen && (
        <div className="mt-0.5 ml-3.5 flex min-w-0 flex-col gap-0.5 border-l border-border/80 pl-2">
          {tools.map((tool) => (
            <ToolRow key={tool.id} item={tool} isActive={isActive} />
          ))}
        </div>
      )}
    </div>
  )
}

function ThinkingRow({
  item,
  isActive,
  defaultExpanded,
}: {
  item: Extract<AgentLogItem, { kind: 'thinking' }>
  isActive: boolean
  defaultExpanded: boolean
}) {
  const streamingNow = Boolean(item.streaming && isActive)
  const [open, setOpen] = useState(streamingNow || defaultExpanded)
  const isOpen = defaultExpanded || open
  const preview = item.text.replace(/\s+/g, ' ').trim()

  return (
    <div className="min-w-0 text-xs">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={isOpen}
        className="flex w-full min-w-0 cursor-pointer items-center gap-2 rounded-md px-2 py-1 text-left text-muted-foreground transition-colors hover:bg-hover/60 hover:text-foreground"
      >
        <ChevronRightIcon className={cn('size-3.5 shrink-0 transition-transform', isOpen && 'rotate-90')} />
        {streamingNow ? <Spinner className="size-3 shrink-0" /> : <BrainIcon className="size-3.5 shrink-0" />}
        <span className="shrink-0 font-medium">{streamingNow ? 'Thinking…' : 'Thought process'}</span>
        {!isOpen && preview && (
          <span className="min-w-0 truncate text-[11.5px] text-muted-foreground/80">— {preview}</span>
        )}
      </button>
      {isOpen && (
        <div className="mt-1 mb-1 ml-5.5 border-l-2 border-dashed border-border pl-3 text-[12.5px] leading-relaxed whitespace-pre-wrap wrap-anywhere text-muted-foreground">
          {item.text}
        </div>
      )}
    </div>
  )
}

export function AgentLogViewer({
  logText,
  isActive,
  loading,
  isLegacyTail = false,
  logTruncated = false,
  usage,
  summary,
  report,
  promptSnapshot,
  fileName = 'agent-run.log',
}: {
  logText: string
  isActive: boolean
  loading: boolean
  isLegacyTail?: boolean
  logTruncated?: boolean
  usage?: RemediationRunUsage | null
  summary?: string | null
  report?: RemediationRunReport | null
  promptSnapshot?: string | null
  fileName?: string
}) {
  const parsed = useMemo(() => parseAgentLog(logText), [logText])
  const isStructured = parsed.format === 'structured'
  const hasLog = logText.trim().length > 0
  const hasReport = Boolean(report || summary?.trim())
  const hasPrompt = Boolean(promptSnapshot?.trim())
  const [tab, setTab] = useState<ViewTab>('activity')
  const [filter, setFilter] = useState<ActivityFilter>('all')
  const [query, setQuery] = useState('')
  const [expandThinking, setExpandThinking] = useState(false)
  const [copiedLog, setCopiedLog] = useState(false)
  const [followLive, setFollowLive] = useState(isActive)
  const [atBottom, setAtBottom] = useState(true)

  const bottomSentinelRef = useRef<HTMLDivElement>(null)
  const effectiveTab: ViewTab = (() => {
    if (tab === 'report' && hasReport) return 'report'
    if (tab === 'prompt' && hasPrompt) return 'prompt'
    if (tab === 'raw' && hasLog) return 'raw'
    if (tab === 'activity' && isStructured) return 'activity'
    if (isStructured) return 'activity'
    if (hasLog) return 'raw'
    if (hasReport) return 'report'
    if (hasPrompt) return 'prompt'
    return 'raw'
  })()
  const effectiveUsage = usage ?? parsed.usage ?? null
  const usageLabel = formatUsageSummary(effectiveUsage)
  const usageBreakdown = formatUsageBreakdown(effectiveUsage)

  const counts = useMemo(() => {
    let messages = 0
    let tools = 0
    let errors = 0
    let thinking = 0
    for (const item of parsed.items) {
      if (item.kind === 'message') messages++
      else if (item.kind === 'tool') {
        tools++
        if (item.status === 'error') errors++
      } else if (item.kind === 'error') errors++
      else if (item.kind === 'thinking') thinking++
    }
    return { messages, tools, errors, thinking }
  }, [parsed.items])

  const normalizedQuery = query.trim().toLowerCase()

  const filteredItems = useMemo(() => {
    return parsed.items.filter((item) => {
      if (filter === 'messages' && item.kind !== 'message') return false
      if (filter === 'tools' && item.kind !== 'tool') return false
      if (filter === 'errors' && !(item.kind === 'error' || (item.kind === 'tool' && item.status === 'error'))) {
        return false
      }
      return matchesQuery(item, normalizedQuery)
    })
  }, [parsed.items, filter, normalizedQuery])

  const timelineEntries = useMemo(() => groupTimelineItems(filteredItems), [filteredItems])

  const filteredRaw = useMemo(() => {
    if (!normalizedQuery) return logText
    return logText
      .split(/\r?\n/)
      .filter((line) => line.toLowerCase().includes(normalizedQuery))
      .join('\n')
  }, [logText, normalizedQuery])

  useEffect(() => {
    const sentinel = bottomSentinelRef.current
    if (!sentinel || typeof IntersectionObserver === 'undefined') return
    const observer = new IntersectionObserver(
      ([entry]) => {
        const visible = Boolean(entry?.isIntersecting)
        setAtBottom(visible)
        if (visible && isActive) setFollowLive(true)
        else if (!visible && isActive) setFollowLive(false)
      },
      { threshold: 0.1 },
    )
    observer.observe(sentinel)
    return () => observer.disconnect()
  }, [isActive, effectiveTab])

  useEffect(() => {
    if (isActive && followLive && (effectiveTab === 'activity' || effectiveTab === 'raw')) {
      bottomSentinelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
    }
  }, [logText, isActive, followLive, effectiveTab])

  const jumpToLatest = () => {
    setFollowLive(true)
    bottomSentinelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
  }

  const handleCopyLog = async () => {
    if (effectiveTab === 'prompt' && promptSnapshot) {
      await copyToClipboard(promptSnapshot)
      toast.success('Prompt copied')
    } else if (effectiveTab === 'report' && (report?.summary || summary)) {
      await copyToClipboard(report?.summary || summary || '')
      toast.success('Summary copied')
    } else {
      await copyToClipboard(logText)
      toast.success('Log copied')
    }
    setCopiedLog(true)
    window.setTimeout(() => setCopiedLog(false), 1800)
  }

  const handleDownloadLog = () => {
    const blob = new Blob([logText], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = fileName
    link.click()
    URL.revokeObjectURL(url)
  }

  const canCopyCurrent =
    (effectiveTab === 'prompt' && hasPrompt) ||
    (effectiveTab === 'report' && Boolean(report?.summary || summary)) ||
    hasLog

  return (
    <div className="relative min-w-0 overflow-hidden rounded-xl border bg-card shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-subtle/40 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-md border bg-subtle p-0.5 text-xs" role="tablist" aria-label="Run output view">
            {isStructured && (
              <button
                type="button"
                role="tab"
                aria-selected={effectiveTab === 'activity'}
                onClick={() => setTab('activity')}
                className={cn(
                  'cursor-pointer rounded px-2.5 py-1 font-medium transition-colors',
                  effectiveTab === 'activity'
                    ? 'bg-background text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                Activity
              </button>
            )}
            {hasReport && (
              <button
                type="button"
                role="tab"
                aria-selected={effectiveTab === 'report'}
                onClick={() => setTab('report')}
                className={cn(
                  'cursor-pointer rounded px-2.5 py-1 font-medium transition-colors',
                  effectiveTab === 'report'
                    ? 'bg-background text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                Report
              </button>
            )}
            {hasPrompt && (
              <button
                type="button"
                role="tab"
                aria-selected={effectiveTab === 'prompt'}
                onClick={() => setTab('prompt')}
                className={cn(
                  'cursor-pointer rounded px-2.5 py-1 font-medium transition-colors',
                  effectiveTab === 'prompt'
                    ? 'bg-background text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                Prompt
              </button>
            )}
            {hasLog && (
              <button
                type="button"
                role="tab"
                aria-selected={effectiveTab === 'raw'}
                onClick={() => setTab('raw')}
                className={cn(
                  'cursor-pointer rounded px-2.5 py-1 font-medium transition-colors',
                  effectiveTab === 'raw'
                    ? 'bg-background text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                Raw log
              </button>
            )}
          </div>

          {loading && <Spinner className="size-3.5 text-muted-foreground" />}
          {usageLabel && (
            <span className="text-xs tabular-nums text-muted-foreground" title={usageBreakdown}>
              {usageLabel}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {(effectiveTab === 'activity' || effectiveTab === 'raw') && hasLog && (
            <div className="relative w-52 max-sm:w-full">
              <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={effectiveTab === 'raw' ? 'Filter lines…' : 'Search activity…'}
                aria-label="Filter log output"
                className="h-7 pr-7 pl-8 text-xs"
              />
              {query && (
                <button
                  type="button"
                  onClick={() => setQuery('')}
                  aria-label="Clear search"
                  className="absolute top-1/2 right-1.5 -translate-y-1/2 cursor-pointer rounded p-0.5 text-muted-foreground hover:text-foreground"
                >
                  <XIcon className="size-3" />
                </button>
              )}
            </div>
          )}

          {(canCopyCurrent || hasLog) && (
            <div className="inline-flex items-center gap-1">
              {canCopyCurrent && (
                <Button type="button" variant="outline" size="sm" onClick={() => void handleCopyLog()}>
                  {copiedLog ? <CheckIcon data-icon="inline-start" /> : <CopyIcon data-icon="inline-start" />}
                  {copiedLog ? 'Copied' : 'Copy'}
                </Button>
              )}
              {hasLog && (
                <Button type="button" variant="outline" size="sm" onClick={handleDownloadLog}>
                  <DownloadIcon data-icon="inline-start" />
                  Download
                </Button>
              )}
            </div>
          )}
        </div>
      </div>

      {effectiveTab === 'activity' && isStructured && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-background/60 px-4 py-2 text-xs">
          <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Filter activity items">
            {(
              [
                ['all', 'All', parsed.items.length],
                ['messages', 'Messages', counts.messages],
                ['tools', 'Actions', counts.tools],
                ['errors', 'Errors', counts.errors],
              ] as [ActivityFilter, string, number][]
            ).map(([key, label, count]) => {
              const active = filter === key
              const isErrorChip = key === 'errors' && count > 0
              return (
                <button
                  key={key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilter(key)}
                  className={cn(
                    'inline-flex cursor-pointer items-center gap-1.5 rounded-md px-2 py-0.5 font-medium transition-colors',
                    active
                      ? 'bg-brand-soft text-primary'
                      : isErrorChip
                        ? 'text-danger-text hover:bg-danger-soft'
                        : 'text-muted-foreground hover:bg-hover hover:text-foreground',
                  )}
                >
                  <span>{label}</span>
                  <span className="text-[11px] tabular-nums opacity-75">{count}</span>
                </button>
              )
            })}
          </div>

          {counts.thinking > 0 && (
            <button
              type="button"
              aria-pressed={expandThinking}
              onClick={() => setExpandThinking((v) => !v)}
              className={cn(
                'inline-flex cursor-pointer items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium transition-colors',
                expandThinking
                  ? 'bg-subtle text-foreground'
                  : 'text-muted-foreground hover:bg-hover hover:text-foreground',
              )}
            >
              <BrainIcon className="size-3.5" />
              {expandThinking ? 'Collapse thoughts' : `Expand thoughts (${counts.thinking})`}
            </button>
          )}
        </div>
      )}

      {effectiveTab === 'report' && hasReport ? (
        <RemediationRunReportView report={report} fallbackSummary={summary} />
      ) : effectiveTab === 'prompt' && hasPrompt ? (
        <div className="min-w-0">
          <div className="border-b bg-subtle/20 px-4 py-2 text-xs text-muted-foreground">
            Prompt delivered to the coding agent on stdin when this run was queued.
          </div>
          <pre className="min-w-0 overflow-x-auto bg-code px-4 py-3 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap wrap-anywhere">
            {promptSnapshot}
          </pre>
        </div>
      ) : effectiveTab === 'activity' ? (
        <div className="flex min-w-0 flex-col gap-3.5 px-5 py-4">
          {(parsed.truncatedHead || isLegacyTail) && (
            <div className="rounded-md border border-dashed bg-subtle/40 px-3 py-2 text-xs text-muted-foreground">
              This run was recorded before incremental log storage; showing the latest 64 KB captured by the worker.
            </div>
          )}

          {timelineEntries.length === 0 ? (
            <p className="py-6 text-center text-xs text-muted-foreground">
              {normalizedQuery || filter !== 'all'
                ? 'No log entries match the current filter.'
                : 'No structured activity recorded yet.'}
            </p>
          ) : (
            timelineEntries.map((entry) => {
              if (entry.kind === 'tool-group') {
                return (
                  <ToolGroupRow
                    key={entry.id}
                    tools={entry.tools}
                    isActive={isActive}
                    forceOpen={Boolean(normalizedQuery) || filter === 'tools' || filter === 'errors'}
                  />
                )
              }

              const { item } = entry
              switch (item.kind) {
                case 'message':
                  return (
                    <div key={item.id} className="min-w-0 py-0.5">
                      <Markdown
                        content={item.text}
                        className="min-w-0 text-[13.5px] leading-relaxed wrap-anywhere [&_code]:wrap-anywhere [&_pre]:overflow-x-auto [&_table]:block [&_table]:max-w-full [&_table]:overflow-x-auto"
                      />
                      {item.streaming && isActive && (
                        <span className="mt-1.5 inline-flex items-center gap-1.5 text-xs text-muted-foreground">
                          <Spinner className="size-3" /> Streaming…
                        </span>
                      )}
                    </div>
                  )
                case 'thinking':
                  return (
                    <ThinkingRow
                      key={item.id}
                      item={item}
                      isActive={isActive}
                      defaultExpanded={expandThinking}
                    />
                  )
                case 'tool':
                  return <ToolRow key={item.id} item={item} isActive={isActive} />
                case 'status':
                  return (
                    <div key={item.id} className="flex min-w-0 items-center gap-2 py-0.5 text-xs text-muted-foreground">
                      <span className="size-1.5 shrink-0 rounded-full bg-border-strong" aria-hidden="true" />
                      <span className="font-medium">{item.label}</span>
                      {item.detail && <span className="min-w-0 font-mono text-[11.5px] wrap-anywhere">· {item.detail}</span>}
                      <span className="h-px flex-1 bg-border/60" aria-hidden="true" />
                    </div>
                  )
                case 'error':
                  return (
                    <div
                      key={item.id}
                      className="flex min-w-0 items-start gap-2 rounded-md border border-danger-border bg-danger-soft px-3 py-2.5 text-xs text-danger-text"
                    >
                      <AlertCircleIcon className="mt-0.5 size-4 shrink-0" />
                      <span className="min-w-0 whitespace-pre-wrap wrap-anywhere">{item.message}</span>
                    </div>
                  )
                case 'raw':
                  return (
                    <div key={item.id} className="min-w-0">
                      <pre className="min-w-0 overflow-x-auto rounded-md border bg-code px-3 py-2 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap wrap-anywhere text-muted-foreground">
                        {item.text}
                      </pre>
                    </div>
                  )
              }
            })
          )}

          {isActive && (
            <div className="flex items-center gap-2 pt-1 text-xs text-muted-foreground">
              <Spinner className="size-3.5 text-primary" />
              <span>Agent is running — new activity appears automatically.</span>
            </div>
          )}

          {logTruncated && (
            <div className="rounded-md border border-dashed border-warn-border bg-warn-soft/50 px-3 py-2 text-xs text-warn-text">
              This run reached the 4 MB stored log limit; later log lines were omitted. The complete log remains on the worker host.
            </div>
          )}

          <div ref={bottomSentinelRef} className="h-px" />
        </div>
      ) : (
        <div className="min-w-0">
          {filteredRaw ? (
            <pre className="min-w-0 overflow-x-auto bg-code px-4 py-3 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap wrap-anywhere">
              {filteredRaw}
            </pre>
          ) : (
            <p className="py-8 text-center text-xs text-muted-foreground">
              {normalizedQuery ? 'No lines match the current filter.' : 'No raw log output captured.'}
            </p>
          )}
          {logTruncated && (
            <div className="mx-4 my-3 rounded-md border border-dashed border-warn-border bg-warn-soft/50 px-3 py-2 text-xs text-warn-text">
              This run reached the 4 MB stored log limit; later log lines were omitted. The complete log remains on the worker host.
            </div>
          )}
          <div ref={bottomSentinelRef} className="h-px" />
        </div>
      )}

      {isActive && !atBottom && (effectiveTab === 'activity' || effectiveTab === 'raw') && (
        <div className="sticky right-4 bottom-4 flex justify-end p-3 pointer-events-none">
          <Button
            type="button"
            size="sm"
            onClick={jumpToLatest}
            className="pointer-events-auto shadow-md"
          >
            <ArrowDownIcon data-icon="inline-start" />
            Jump to latest
          </Button>
        </div>
      )}
    </div>
  )
}
