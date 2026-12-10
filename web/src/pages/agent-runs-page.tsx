import { useEffect, useState, type ReactNode } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { BotIcon, ExternalLinkIcon, FileTextIcon, XCircleIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Empty, EmptyState, Mono, Note, PageHeader } from '@/components/page'
import { RemediationRunStatusTag } from '@/components/remediation-run-details'
import { Tag } from '@/components/tags'
import { cancelRemediationApi, fetchRemediationsApi } from '@/lib/api'
import { formatDateTime, relativeTime } from '@/lib/dates'
import { hasRole } from '@/lib/domain'
import {
  ACTIVE_STATUSES,
  formatAgentCli,
  formatCostUsd,
  formatRunDuration,
  formatTokens,
  formatUsageBreakdown,
  isInProgress,
  resolveTotalTokens,
  runScopeLabel,
} from '@/lib/remediation-runs'
import { cn } from '@/lib/utils'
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

export function AgentRunsPage() {
  const navigate = useNavigate()
  const { me, myProjects, remediationTick, notifyRemediationChange } = useSession()
  const [params, setParams] = useSearchParams()
  const [runs, setRuns] = useState<RemediationRun[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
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
  const selectStatus = (value: StatusFilter) =>
    setParam('status', value !== 'all' && statusFilter === value ? 'all' : value, 'all')
  const runProjects = myProjects.filter((p) => runs.some((r) => r.projectId === p.id))

  const statusTabs: Array<{
    value: StatusFilter
    label: string
    count: number
    dotClass?: string
    pulse?: boolean
  }> = [
    { value: 'all', label: 'All', count: byProject.length },
    { value: 'active', label: 'In progress', count: counts.active, dotClass: 'bg-info-text', pulse: counts.active > 0 },
    { value: 'queued', label: 'Queued', count: counts.queued, dotClass: 'bg-muted-foreground/60' },
    { value: 'succeeded', label: 'PR opened', count: counts.succeeded, dotClass: 'bg-ok-text' },
    { value: 'no_changes', label: 'No changes', count: counts.noChanges, dotClass: 'bg-muted-foreground/45' },
    { value: 'failed', label: 'Failed', count: counts.failed, dotClass: 'bg-danger-text' },
    { value: 'cancelled', label: 'Cancelled', count: counts.cancelled, dotClass: 'bg-muted-foreground/35' },
  ]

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

      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div
          role="group"
          aria-label="Filter by status"
          className="flex flex-wrap items-center gap-0.5 rounded-lg border bg-subtle p-1"
        >
          {statusTabs.map((tab) => {
            const active = statusFilter === tab.value
            const muted = !active && tab.value !== 'all' && tab.count === 0
            return (
              <button
                key={tab.value}
                type="button"
                aria-pressed={active}
                onClick={() => selectStatus(tab.value)}
                className={cn(
                  'inline-flex cursor-pointer items-center gap-1.5 rounded-md px-2.5 py-1 text-[12.5px] transition-colors focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring',
                  active
                    ? 'bg-background font-semibold text-foreground shadow-xs'
                    : 'font-medium text-muted-foreground hover:text-foreground',
                  muted && 'opacity-65 hover:opacity-100',
                )}
              >
                {tab.dotClass && (
                  <span
                    className={cn('size-1.5 shrink-0 rounded-full', tab.dotClass, tab.pulse && 'animate-pulse')}
                    aria-hidden="true"
                  />
                )}
                <span>{tab.label}</span>
                <span
                  className={cn(
                    'rounded-full px-1.5 py-px text-[11px] font-semibold tabular-nums',
                    active ? 'bg-brand-soft text-primary' : 'bg-background/70 text-muted-foreground',
                  )}
                >
                  {tab.count}
                </span>
              </button>
            )
          })}
        </div>

        {runProjects.length > 1 && (
          <FilterSelect
            label="Project"
            value={projectFilter}
            onChange={(v) => setParam('project', v, ALL)}
            options={[[ALL, 'All projects'], ...runProjects.map((p) => [p.id, p.name] as [string, string])]}
          />
        )}
      </div>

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
                <Th className="w-px">Status</Th>
                <Th>Project</Th>
                <Th>Scope</Th>
                <Th>Agent</Th>
                <Th className="w-px">Usage</Th>
                <Th className="w-px">Triggered</Th>
                <Th className="w-px">Duration</Th>
                <Th className="w-px" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((run) => {
                const project = myProjects.find((p) => p.id === run.projectId)
                const canCancel = ACTIVE_STATUSES.has(run.status) && project !== undefined && hasRole(me, project, 'maintainer')
                const cliLabel = formatAgentCli(run.agentPreset, run.agentCliBinary)
                const totalTokens = resolveTotalTokens(run.usage)
                const costUsd = run.usage?.costUsd
                const usageBreakdown = formatUsageBreakdown(run.usage)
                return (
                  <TableRow
                    key={run.id}
                    onClick={() => navigate(`/agent-runs/${run.id}`, { state: { run } })}
                    className="cursor-pointer transition-colors hover:bg-hover"
                  >
                    <TableCell className="px-3 py-3 align-top whitespace-nowrap">
                      <RemediationRunStatusTag status={run.status} />
                    </TableCell>
                    <TableCell className="px-3 py-3 align-top whitespace-normal">
                      <Link
                        to={`/projects/${run.projectId}/vulnerabilities`}
                        onClick={(e) => e.stopPropagation()}
                        className="font-semibold text-foreground wrap-anywhere hover:text-primary hover:underline"
                      >
                        {run.projectName}
                      </Link>
                      {run.triggeredByName && (
                        <div className="mt-0.5 text-[11.5px] text-muted-foreground wrap-anywhere">by {run.triggeredByName}</div>
                      )}
                    </TableCell>
                    <TableCell className="px-3 py-3 align-top whitespace-normal">
                      <div className="font-medium wrap-anywhere">{runScopeLabel(run)}</div>
                      <Mono className="block text-[11px] text-muted-foreground wrap-anywhere">{run.branchName}</Mono>
                    </TableCell>
                    <TableCell className="px-3 py-3 align-top whitespace-normal text-muted-foreground">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="wrap-anywhere text-foreground">{run.agentProfileName ?? 'Coding agent'}</span>
                        {cliLabel && <Tag tone="neutral">{cliLabel}</Tag>}
                      </div>
                      {run.agentModel && <Mono className="mt-0.5 block text-[11px] wrap-anywhere">{run.agentModel}</Mono>}
                    </TableCell>
                    <TableCell
                      className="px-3 py-3 align-top font-mono whitespace-nowrap tabular-nums text-muted-foreground"
                      title={usageBreakdown}
                    >
                      {costUsd !== undefined ? (
                        <>
                          <div className="text-foreground">{formatCostUsd(costUsd)}</div>
                          {totalTokens !== undefined && (
                            <div className="text-[11px] text-muted-foreground">{formatTokens(totalTokens)} tok</div>
                          )}
                        </>
                      ) : totalTokens !== undefined ? (
                        <div>{formatTokens(totalTokens)} tok</div>
                      ) : (
                        '—'
                      )}
                    </TableCell>
                    <TableCell
                      className="px-3 py-3 align-top whitespace-nowrap"
                      title={`Triggered ${formatDateTime(run.createdAt)} · ${run.startedAt ? `started ${formatDateTime(run.startedAt)}` : 'waiting for a worker'}`}
                    >
                      {relativeTime(run.createdAt)}
                    </TableCell>
                    <TableCell className="px-3 py-3 align-top font-mono whitespace-nowrap tabular-nums text-muted-foreground">
                      {formatRunDuration(run, now)}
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
                        <Button variant="ghost" size="sm" asChild>
                          <Link to={`/agent-runs/${run.id}`} state={{ run }}>
                            <FileTextIcon className="size-3.5" />
                            Logs
                          </Link>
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
    </>
  )
}

function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <TableHead
      className={cn(
        'h-auto px-3 py-2.5 text-[11.5px] font-semibold tracking-wide text-muted-foreground uppercase',
        className,
      )}
    >
      {children}
    </TableHead>
  )
}
