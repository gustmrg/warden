import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertCircleIcon,
  BrainIcon,
  CheckCircle2Icon,
  ChevronRightIcon,
  TerminalIcon,
  WrenchIcon,
  XCircleIcon,
} from 'lucide-react'
import { Markdown } from '@/components/markdown'
import { Spinner } from '@/components/ui/spinner'
import { parseAgentLog, type AgentLogItem, type AgentLogUsage } from '@/lib/agent-log-parser'
import { cn } from '@/lib/utils'

const MAX_TOOL_OUTPUT_CHARS = 8000

function formatTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`
  return String(n)
}

function formatUsageSummary(usage: AgentLogUsage): string | null {
  const parts: string[] = []
  if (usage.totalTokens !== undefined) {
    parts.push(`${formatTokens(usage.totalTokens)} tokens`)
  } else if (usage.inputTokens !== undefined || usage.outputTokens !== undefined) {
    const total = (usage.inputTokens ?? 0) + (usage.outputTokens ?? 0)
    parts.push(`${formatTokens(total)} tokens`)
  }
  if (usage.costUsd !== undefined && usage.costUsd > 0) {
    parts.push(`$${usage.costUsd < 0.01 ? usage.costUsd.toFixed(4) : usage.costUsd.toFixed(3)}`)
  }
  return parts.length > 0 ? parts.join(' · ') : null
}

function formatArgsBlock(args: unknown): string | null {
  if (args === undefined || args === null) return null
  if (typeof args === 'string') return args
  try {
    return JSON.stringify(args, null, 2)
  } catch {
    return String(args)
  }
}

function ToolCard({
  item,
  isActive,
}: {
  item: Extract<AgentLogItem, { kind: 'tool' }>
  isActive: boolean
}) {
  const runningNow = item.status === 'running' && isActive
  const argsText = formatArgsBlock(item.args)
  const hasDetails = Boolean(argsText || item.output)
  const truncatedOutput =
    item.output && item.output.length > MAX_TOOL_OUTPUT_CHARS
      ? `${item.output.slice(0, MAX_TOOL_OUTPUT_CHARS)}\n… (${item.output.length - MAX_TOOL_OUTPUT_CHARS} more characters)`
      : item.output

  const icon = runningNow ? (
    <Spinner className="size-3.5 shrink-0 text-primary" />
  ) : item.status === 'error' ? (
    <XCircleIcon className="size-3.5 shrink-0 text-danger-text" />
  ) : item.status === 'done' ? (
    <CheckCircle2Icon className="size-3.5 shrink-0 text-ok-text" />
  ) : item.name.toLowerCase().includes('bash') || item.name.toLowerCase().includes('shell') ? (
    <TerminalIcon className="size-3.5 shrink-0 text-muted-foreground" />
  ) : (
    <WrenchIcon className="size-3.5 shrink-0 text-muted-foreground" />
  )

  if (!hasDetails) {
    return (
      <div className="flex min-w-0 items-center gap-2 rounded-md border bg-background px-2.5 py-1.5 text-xs">
        {icon}
        <span className="shrink-0 font-mono font-medium text-foreground">{item.name}</span>
        {item.summary && (
          <span className="min-w-0 truncate font-mono text-[11.5px] text-muted-foreground">{item.summary}</span>
        )}
      </div>
    )
  }

  return (
    <details
      className={cn(
        'group min-w-0 rounded-md border bg-background text-xs',
        item.status === 'error' && 'border-danger-border/70',
      )}
    >
      <summary className="flex min-w-0 cursor-pointer list-none items-center gap-2 px-2.5 py-1.5 select-none [&::-webkit-details-marker]:hidden">
        <ChevronRightIcon className="size-3.5 shrink-0 text-muted-foreground transition-transform group-open:rotate-90" />
        {icon}
        <span className="shrink-0 font-mono font-medium text-foreground">{item.name}</span>
        {item.summary && (
          <span className="min-w-0 truncate font-mono text-[11.5px] text-muted-foreground">{item.summary}</span>
        )}
      </summary>
      <div className="flex min-w-0 flex-col gap-2 border-t bg-subtle/40 p-2.5">
        {argsText && (
          <div className="min-w-0">
            <div className="mb-1 text-[11px] font-medium text-muted-foreground">Arguments</div>
            <pre className="max-h-36 overflow-x-hidden overflow-y-auto rounded border bg-code p-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap wrap-anywhere">
              {argsText}
            </pre>
          </div>
        )}
        {truncatedOutput && (
          <div className="min-w-0">
            <div className="mb-1 text-[11px] font-medium text-muted-foreground">Output</div>
            <pre className="max-h-52 overflow-x-hidden overflow-y-auto rounded border bg-code p-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap wrap-anywhere">
              {truncatedOutput}
            </pre>
          </div>
        )}
      </div>
    </details>
  )
}

function ThinkingBlock({
  item,
  isActive,
}: {
  item: Extract<AgentLogItem, { kind: 'thinking' }>
  isActive: boolean
}) {
  const streamingNow = Boolean(item.streaming && isActive)
  return (
    <details open={streamingNow} className="group min-w-0 rounded-md border border-dashed bg-subtle/40 text-xs">
      <summary className="flex min-w-0 cursor-pointer list-none items-center gap-1.5 px-2.5 py-1.5 text-muted-foreground select-none [&::-webkit-details-marker]:hidden">
        <ChevronRightIcon className="size-3.5 shrink-0 transition-transform group-open:rotate-90" />
        {streamingNow ? <Spinner className="size-3 shrink-0" /> : <BrainIcon className="size-3.5 shrink-0" />}
        <span className="font-medium">{streamingNow ? 'Thinking…' : 'Thought process'}</span>
      </summary>
      <div className="min-w-0 border-t border-dashed px-2.5 py-2 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap wrap-anywhere text-muted-foreground">
        {item.text}
      </div>
    </details>
  )
}

export function AgentLogViewer({
  logTail,
  isActive,
  loading,
}: {
  logTail: string
  isActive: boolean
  loading: boolean
}) {
  const parsed = useMemo(() => parseAgentLog(logTail), [logTail])
  const isStructured = parsed.format === 'structured'
  const [viewMode, setViewMode] = useState<'formatted' | 'raw'>('formatted')
  const effectiveMode = isStructured ? viewMode : 'raw'
  const usageLabel = parsed.usage ? formatUsageSummary(parsed.usage) : null

  const scrollRef = useRef<HTMLDivElement>(null)
  const rawRef = useRef<HTMLPreElement>(null)
  const followLog = useRef(true)

  useEffect(() => {
    const el = effectiveMode === 'formatted' ? scrollRef.current : rawRef.current
    if (el && followLog.current) {
      el.scrollTop = el.scrollHeight
    }
  }, [logTail, effectiveMode])

  const handleScroll = (el: HTMLElement) => {
    followLog.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24
  }

  return (
    <div className="min-w-0">
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
          <span>Worker log output</span>
          {loading && <Spinner className="size-3" />}
          {usageLabel && <span className="font-normal text-[11.5px] text-muted-foreground/80">· {usageLabel}</span>}
        </div>
        {isStructured && (
          <div className="inline-flex rounded-md border bg-subtle p-0.5 text-[11.5px]" role="group" aria-label="Log view mode">
            <button
              type="button"
              onClick={() => setViewMode('formatted')}
              className={cn(
                'rounded px-2 py-0.5 font-medium transition-colors',
                viewMode === 'formatted'
                  ? 'bg-background text-foreground shadow-xs'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Formatted
            </button>
            <button
              type="button"
              onClick={() => setViewMode('raw')}
              className={cn(
                'rounded px-2 py-0.5 font-medium transition-colors',
                viewMode === 'raw'
                  ? 'bg-background text-foreground shadow-xs'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Raw
            </button>
          </div>
        )}
      </div>

      {effectiveMode === 'formatted' ? (
        <div
          ref={scrollRef}
          onScroll={(e) => handleScroll(e.currentTarget)}
          className="flex max-h-[26rem] min-w-0 flex-col gap-2 overflow-x-hidden overflow-y-auto rounded-md border bg-subtle/30 p-3"
        >
          {parsed.truncatedHead && (
            <div className="text-center text-[11px] text-muted-foreground">
              Earlier output truncated to the latest 64 KB.
            </div>
          )}

          {parsed.items.map((item) => {
            switch (item.kind) {
              case 'message':
                return (
                  <div key={item.id} className="min-w-0 rounded-md border bg-background px-3 py-2">
                    <Markdown
                      content={item.text}
                      className="min-w-0 text-[12.5px] wrap-anywhere [&_code]:wrap-anywhere [&_pre]:overflow-x-hidden [&_pre]:whitespace-pre-wrap [&_pre]:wrap-anywhere [&_table]:block [&_table]:max-w-full [&_table]:overflow-x-auto"
                    />
                    {item.streaming && isActive && (
                      <span className="mt-1 inline-flex items-center gap-1 text-[11px] text-muted-foreground">
                        <Spinner className="size-2.5" /> Streaming…
                      </span>
                    )}
                  </div>
                )
              case 'thinking':
                return <ThinkingBlock key={item.id} item={item} isActive={isActive} />
              case 'tool':
                return <ToolCard key={item.id} item={item} isActive={isActive} />
              case 'status':
                return (
                  <div key={item.id} className="flex min-w-0 flex-wrap items-center gap-1.5 px-1 text-[11.5px] text-muted-foreground">
                    <span className="font-medium">{item.label}</span>
                    {item.detail && <span className="min-w-0 font-mono text-[11px] wrap-anywhere">· {item.detail}</span>}
                  </div>
                )
              case 'error':
                return (
                  <div
                    key={item.id}
                    className="flex min-w-0 items-start gap-2 rounded-md border border-danger-border bg-danger-soft px-2.5 py-2 text-xs text-danger-text"
                  >
                    <AlertCircleIcon className="mt-0.5 size-3.5 shrink-0" />
                    <span className="min-w-0 whitespace-pre-wrap wrap-anywhere">{item.message}</span>
                  </div>
                )
              case 'raw':
                return (
                  <pre
                    key={item.id}
                    className="min-w-0 overflow-x-hidden rounded-md border bg-code px-2.5 py-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap wrap-anywhere text-muted-foreground"
                  >
                    {item.text}
                  </pre>
                )
            }
          })}
        </div>
      ) : (
        <pre
          ref={rawRef}
          onScroll={(e) => handleScroll(e.currentTarget)}
          className="max-h-[26rem] min-w-0 overflow-x-hidden overflow-y-auto rounded-md border bg-code p-3 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap wrap-anywhere"
        >
          {logTail}
        </pre>
      )}
    </div>
  )
}
