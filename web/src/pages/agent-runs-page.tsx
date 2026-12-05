import { useEffect, useState, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import {
  BotIcon,
  CircleCheckIcon,
  CircleMinusIcon,
  CircleSlashIcon,
  CircleXIcon,
  ClockIcon,
  ExternalLinkIcon,
  FileTextIcon,
  LoaderIcon,
  XCircleIcon,
} from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Empty, EmptyState, Mono, Note, PageHeader, Stat, Stats } from '@/components/page'
import { RemediationRunDetailsDialog, RemediationRunStatusTag } from '@/components/remediation-run-details'
import { cancelRemediationApi, fetchRemediationsApi } from '@/lib/api'
import { formatDateTime, relativeTime } from '@/lib/dates'
import { hasRole } from '@/lib/domain'
import { ACTIVE_STATUSES, isInProgress, runScopeLabel } from '@/lib/remediation-runs'
import { useSession } from '@/providers/session'
import type { RemediationRun, RemediationStatus } from '@/types/domain'

const RUN_LIMIT = 200
const POLL_MS = 5000

type StatusFilter = 'all' | 'queued' | 'active' | 'succeeded' | 'no_changes' | 'failed' | 'cancelled'

const STATUS_FILTERS: StatusFilter[] = ['queued', 'active', 'succeeded', 'no_changes', 'failed', 'cancelled']

function matchesStatus(status: RemediationStatus, filter: StatusFilter): boolean {
  if (filter === 'all') return true
  if (filter === 'active') return isInProgress(status)
  return status === filter
}

function formatDuration(run: RemediationRun, now: number): string {
  if (!run.startedAt) return '—'
  const end = run.finishedAt ? Date.parse(run.finishedAt) : now
  const secs = Math.max(0, Math.round((end - Date.parse(run.startedAt)) / 1000))
  if (secs < 60) return `${secs}s`
  const mins = Math.floor(secs / 60)
  if (mins < 60) return `${mins}m ${secs % 60}s`
  return `${Math.floor(mins / 60)}h ${mins % 60}m`
}

export function AgentRunsPage() {
  const { me, myProjects, remediationTick, notifyRemediationChange } = useSession()
  const [params, setParams] = useSearchParams()
  const [runs, setRuns] = useState<RemediationRun[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [detailRun, setDetailRun] = useState<RemediationRun | null>(null)
  const [cancellingId, setCancellingId] = useState<string | null>(null)
  const [now, setNow] = useState(() => Date.now())

  const statusParam = params.get('status')
  const statusFilter: StatusFilter = STATUS_FILTERS.find((f) => f === statusParam) ?? 'all'
  const projectFilter = params.get('project') ?? ALL

  const setParam = (key: 'status' | 'project', value: string, defaultVal: string) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (value === defaultVal) next.delete(key)
        else next.set(key, value)
        return next
      },
      { replace: true },
    )

  useEffect(() => {
    let active = true
    fetchRemediationsApi({ limit: RUN_LIMIT })
      .then((list) => {
        if (!active) return
        setRuns(list)
        setError(null)
        setNow(Date.now())
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load agent runs')
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [remediationTick])

  const hasActive = runs.some((r) => ACTIVE_STATUSES.has(r.status))
  useEffect(() => {
    if (!hasActive) return
    let active = true
    const id = window.setInterval(() => {
      fetchRemediationsApi({ limit: RUN_LIMIT })
        .then((list) => {
          if (!active) return
          setRuns(list)
          setNow(Date.now())
        })
        .catch(() => {
          // keep the last list on transient errors
        })
    }, POLL_MS)
    return () => {
      active = false
      window.clearInterval(id)
    }
  }, [hasActive])

  // Tick the clock locally so in-progress durations count every second between list refreshes.
  const hasRunInProgress = runs.some((r) => r.startedAt && !r.finishedAt)
  useEffect(() => {
    if (!hasRunInProgress) return
    const id = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(id)
  }, [hasRunInProgress])

  const handleCancel = async (run: RemediationRun) => {
    setCancellingId(run.id)
    try {
      await cancelRemediationApi(run.id)
      toast.success('Agent run cancelled')
      notifyRemediationChange()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to cancel run')
    } finally {
      setCancellingId(null)
    }
  }

  const byProject = projectFilter === ALL ? runs : runs.filter((r) => r.projectId === projectFilter)
  const counts = {
    queued: byProject.filter((r) => r.status === 'queued').length,
    active: byProject.filter((r) => isInProgress(r.status)).length,
    succeeded: byProject.filter((r) => r.status === 'succeeded').length,
    noChanges: byProject.filter((r) => r.status === 'no_changes').length,
    failed: byProject.filter((r) => r.status === 'failed').length,
    cancelled: byProject.filter((r) => r.status === 'cancelled').length,
  }
  const visible = byProject.filter((r) => matchesStatus(r.status, statusFilter))
  const toggleStatus = (value: StatusFilter) => setParam('status', statusFilter === value ? 'all' : value, 'all')
  const runProjects = myProjects.filter((p) => runs.some((r) => r.projectId === p.id))

  return (
    <>
      <PageHeader
        title="Agent runs"
        sub={`Coding agent jobs queued from Fix with agent, with their progress and pull requests. Shows the latest ${RUN_LIMIT} runs.`}
      />

      {error && (
        <Note tone="warn" className="mb-4">
          Unable to load agent runs ({error}).
        </Note>
      )}

      <Stats>
        <Stat
          value={counts.queued}
          label="Queued"
          icon={<ClockIcon />}
          active={statusFilter === 'queued'}
          onClick={() => toggleStatus('queued')}
        />
        <Stat
          value={counts.active}
          label="In progress"
          tone="info"
          icon={<LoaderIcon />}
          active={statusFilter === 'active'}
          onClick={() => toggleStatus('active')}
        />
        <Stat
          value={counts.succeeded}
          label="PR opened"
          tone="ok"
          icon={<CircleCheckIcon />}
          active={statusFilter === 'succeeded'}
          onClick={() => toggleStatus('succeeded')}
        />
        <Stat
          value={counts.noChanges}
          label="No changes needed"
          icon={<CircleMinusIcon />}
          active={statusFilter === 'no_changes'}
          onClick={() => toggleStatus('no_changes')}
        />
        <Stat
          value={counts.failed}
          label="Failed"
          tone="danger"
          icon={<CircleXIcon />}
          active={statusFilter === 'failed'}
          onClick={() => toggleStatus('failed')}
        />
        <Stat
          value={counts.cancelled}
          label="Cancelled"
          icon={<CircleSlashIcon />}
          active={statusFilter === 'cancelled'}
          onClick={() => toggleStatus('cancelled')}
        />
      </Stats>

      {runProjects.length > 1 && (
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <FilterSelect
            label="Project"
            value={projectFilter}
            onChange={(v) => setParam('project', v, ALL)}
            options={[[ALL, 'All projects'], ...runProjects.map((p) => [p.id, p.name] as [string, string])]}
          />
        </div>
      )}

      <Card className="gap-0 overflow-hidden py-0">
        {loading ? (
          <Empty>Loading agent runs...</Empty>
        ) : runs.length === 0 ? (
          <EmptyState icon={<BotIcon />} title="No agent runs yet">
            Use <b>Fix with agent</b> on a vulnerability, or <b>Fix</b> on a project, to queue a coding agent run. Its progress
            shows up here.
          </EmptyState>
        ) : visible.length === 0 ? (
          <Empty>No agent runs match these filters.</Empty>
        ) : (
          <Table className="text-[13px]">
            <TableHeader className="bg-subtle">
              <TableRow className="hover:bg-transparent">
                <Th>Status</Th>
                <Th>Project</Th>
                <Th>Scope</Th>
                <Th>Agent</Th>
                <Th>Triggered</Th>
                <Th>Duration</Th>
                <Th className="w-px" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((run) => {
                const project = myProjects.find((p) => p.id === run.projectId)
                const canCancel = ACTIVE_STATUSES.has(run.status) && project !== undefined && hasRole(me, project, 'maintainer')
                return (
                  <TableRow key={run.id} onClick={() => setDetailRun(run)} className="cursor-pointer transition-colors hover:bg-hover">
                    <TableCell className="px-3.5 py-3 align-top">
                      <RemediationRunStatusTag status={run.status} />
                      {run.status === 'failed' && run.errorMessage && (
                        <div className="mt-1 line-clamp-2 max-w-44 text-[11.5px] leading-snug whitespace-normal text-danger-text" title={run.errorMessage}>
                          {run.errorMessage}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="px-3.5 py-3 align-top">
                      <Link
                        to={`/projects/${run.projectId}/vulnerabilities`}
                        onClick={(e) => e.stopPropagation()}
                        className="font-semibold text-foreground hover:text-primary hover:underline"
                      >
                        {run.projectName}
                      </Link>
                      {run.triggeredByName && (
                        <div className="mt-0.5 text-[11.5px] text-muted-foreground">by {run.triggeredByName}</div>
                      )}
                    </TableCell>
                    <TableCell className="px-3.5 py-3 align-top">
                      <div className="font-medium">{runScopeLabel(run)}</div>
                      <Mono className="text-[11px] text-muted-foreground">{run.branchName}</Mono>
                    </TableCell>
                    <TableCell className="px-3.5 py-3 align-top text-muted-foreground">
                      {run.agentProfileName ?? 'Coding agent'}
                      {run.agentModel && <Mono className="block text-[11px]">{run.agentModel}</Mono>}
                    </TableCell>
                    <TableCell
                      className="px-3.5 py-3 align-top whitespace-nowrap"
                      title={`Triggered ${formatDateTime(run.createdAt)} · ${run.startedAt ? `started ${formatDateTime(run.startedAt)}` : 'waiting for a worker'}`}
                    >
                      {relativeTime(run.createdAt)}
                    </TableCell>
                    <TableCell className="px-3.5 py-3 align-top font-mono whitespace-nowrap tabular-nums text-muted-foreground">
                      {formatDuration(run, now)}
                    </TableCell>
                    <TableCell className="px-2.5 py-2.5 text-right align-top whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      <div className="inline-flex items-center gap-1">
                        {run.prUrl && (
                          <Button variant="outline" size="sm" asChild>
                            <a href={run.prUrl} target="_blank" rel="noreferrer">
                              {run.prNumber ? `PR #${run.prNumber}` : 'Open PR'}
                              <ExternalLinkIcon className="size-3 opacity-70" />
                            </a>
                          </Button>
                        )}
                        <Button variant="ghost" size="sm" onClick={() => setDetailRun(run)}>
                          <FileTextIcon className="size-3.5" />
                          Logs
                        </Button>
                        {canCancel && (
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={cancellingId === run.id}
                            onClick={() => void handleCancel(run)}
                          >
                            {cancellingId === run.id ? <Spinner className="size-3.5" /> : <XCircleIcon className="size-3.5" />}
                            Cancel
                          </Button>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
      </Card>

      <RemediationRunDetailsDialog run={detailRun} onClose={() => setDetailRun(null)} />
    </>
  )
}

function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <TableHead
      className={`h-auto px-3.5 py-2.5 text-[11.5px] font-semibold tracking-wide text-muted-foreground uppercase ${className ?? ''}`}
    >
      {children}
    </TableHead>
  )
}
