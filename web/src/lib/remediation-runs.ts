import type { TagTone } from '@/components/tags'
import type { RemediationRun, RemediationStatus } from '@/types/domain'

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
