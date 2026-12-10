import type { TagTone } from '@/components/tags'
import type { AgentPreset, RemediationRun, RemediationRunUsage, RemediationStatus } from '@/types/domain'

export const ACTIVE_STATUSES = new Set<RemediationStatus>(['queued', 'cloning', 'running', 'verifying', 'opening_pr'])

// A queued run is active (it can still be cancelled) but has not been picked up by a worker yet.
export function isInProgress(status: RemediationStatus): boolean {
  return ACTIVE_STATUSES.has(status) && status !== 'queued'
}

export const STATUS_META: Record<RemediationStatus, { label: string; tone: TagTone }> = {
  queued: { label: 'Queued', tone: 'neutral' },
  cloning: { label: 'Cloning repo', tone: 'info' },
  running: { label: 'Agent running', tone: 'info' },
  verifying: { label: 'Verifying fix', tone: 'info' },
  opening_pr: { label: 'Opening PR', tone: 'info' },
  succeeded: { label: 'PR opened', tone: 'ok' },
  no_changes: { label: 'No changes needed', tone: 'neutral' },
  failed: { label: 'Failed', tone: 'danger' },
  cancelled: { label: 'Cancelled', tone: 'muted' },
}

export const AGENT_PRESET_LABELS: Record<AgentPreset, { label: string; defaultBinary: string }> = {
  claude: { label: 'Claude Code', defaultBinary: 'claude' },
  codex: { label: 'Codex CLI', defaultBinary: 'codex' },
  opencode: { label: 'OpenCode', defaultBinary: 'opencode' },
  gemini: { label: 'Gemini CLI', defaultBinary: 'gemini' },
  pi: { label: 'Pi Coding Agent', defaultBinary: 'pi' },
  custom: { label: 'Custom CLI', defaultBinary: '' },
}

export function formatAgentCli(preset?: AgentPreset | null, binary?: string | null): string | null {
  const cleanBin = binary?.trim() || ''
  if (preset && preset in AGENT_PRESET_LABELS) {
    const meta = AGENT_PRESET_LABELS[preset]
    if (preset === 'custom') {
      return cleanBin || meta.label
    }
    if (cleanBin && cleanBin !== meta.defaultBinary) {
      return `${meta.label} (${cleanBin})`
    }
    return meta.label
  }
  return cleanBin || null
}

export function formatTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`
  return String(n)
}

export function formatCostUsd(usd: number): string {
  if (usd < 0.01) return `$${usd.toFixed(4)}`
  if (usd < 1) return `$${usd.toFixed(3)}`
  return `$${usd.toFixed(2)}`
}

export function resolveTotalTokens(usage?: RemediationRunUsage | null): number | undefined {
  if (!usage) return undefined
  if (usage.totalTokens !== undefined) return usage.totalTokens
  if (
    usage.inputTokens === undefined &&
    usage.outputTokens === undefined &&
    usage.cacheReadTokens === undefined &&
    usage.cacheWriteTokens === undefined
  ) {
    return undefined
  }
  return (usage.inputTokens ?? 0) + (usage.outputTokens ?? 0) + (usage.cacheReadTokens ?? 0) + (usage.cacheWriteTokens ?? 0)
}

export function formatUsageSummary(usage?: RemediationRunUsage | null): string | null {
  if (!usage) return null
  const parts: string[] = []
  const total = resolveTotalTokens(usage)
  if (total !== undefined) {
    parts.push(`${formatTokens(total)} tokens`)
  }
  if (usage.costUsd !== undefined) {
    parts.push(formatCostUsd(usage.costUsd))
  }
  return parts.length > 0 ? parts.join(' · ') : null
}

export function formatUsageBreakdown(usage?: RemediationRunUsage | null): string | undefined {
  if (!usage) return undefined
  const parts: string[] = []
  if (usage.inputTokens !== undefined) parts.push(`Input: ${usage.inputTokens.toLocaleString()}`)
  if (usage.outputTokens !== undefined) parts.push(`Output: ${usage.outputTokens.toLocaleString()}`)
  if (usage.cacheReadTokens !== undefined && usage.cacheReadTokens > 0) {
    parts.push(`Cache read: ${usage.cacheReadTokens.toLocaleString()}`)
  }
  if (usage.cacheWriteTokens !== undefined && usage.cacheWriteTokens > 0) {
    parts.push(`Cache write: ${usage.cacheWriteTokens.toLocaleString()}`)
  }
  if (usage.costUsd !== undefined) parts.push(`CLI-reported cost: ${formatCostUsd(usage.costUsd)}`)
  return parts.length > 0 ? parts.join(' · ') : undefined
}

export function runScopeLabel(run: RemediationRun): string {
  if (run.scopeType === 'project') return 'All packages'
  const sep = run.packageKey.indexOf(':')
  return sep >= 0 ? run.packageKey.slice(sep + 1) : run.packageKey
}

export function formatRunDuration(run: RemediationRun, now: number): string {
  if (!run.startedAt) return '—'
  const end = run.finishedAt ? Date.parse(run.finishedAt) : now
  const secs = Math.max(0, Math.round((end - Date.parse(run.startedAt)) / 1000))
  if (secs < 60) return `${secs}s`
  const mins = Math.floor(secs / 60)
  if (mins < 60) return `${mins}m ${secs % 60}s`
  return `${Math.floor(mins / 60)}h ${mins % 60}m`
}
