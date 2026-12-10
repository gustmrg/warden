import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useLocation, useParams } from 'react-router'
import {
  BotIcon,
  CheckIcon,
  ChevronRightIcon,
  ClockIcon,
  CoinsIcon,
  CopyIcon,
  ExternalLinkIcon,
  FolderIcon,
  GitBranchIcon,
  GitPullRequestIcon,
  ShieldAlertIcon,
  UserIcon,
  XCircleIcon,
} from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Spinner } from '@/components/ui/spinner'
import { AgentLogViewer } from '@/components/agent-log-viewer'
import { Breadcrumb, Empty, Mono, Note, PageHeader, type BreadcrumbItem } from '@/components/page'
import { RemediationRunStatusTag } from '@/components/remediation-run-details'
import { KevTag, SeverityTag, StatusTag, Tag } from '@/components/tags'
import { cancelRemediationApi, fetchRemediationDetailApi, fetchRemediationLogsApi } from '@/lib/api'
import { formatDateTime, relativeTime } from '@/lib/dates'
import { hasRole } from '@/lib/domain'
import { copyToClipboard } from '@/lib/remediation'
import {
  ACTIVE_STATUSES,
  formatAgentCli,
  formatRunDuration,
  formatUsageBreakdown,
  formatUsageSummary,
  runScopeLabel,
} from '@/lib/remediation-runs'
import { useSession } from '@/providers/session'
import type { RemediationLogChunk, RemediationRun } from '@/types/domain'

const POLL_MS = 3000

export function AgentRunDetailPage() {
  const { id } = useParams()
  const location = useLocation()
  const { me, myProjects, remediationTick, notifyRemediationChange } = useSession()

  const initialSummary = (location.state as { run?: RemediationRun; from?: BreadcrumbItem[] } | null)?.run
  const stateFrom = (location.state as { from?: BreadcrumbItem[] } | null)?.from

  const [run, setRun] = useState<RemediationRun | null>(
    initialSummary && initialSummary.id === id ? initialSummary : null,
  )
  const [loadingRun, setLoadingRun] = useState(initialSummary?.id !== id)
  const [error, setError] = useState<string | null>(null)
  const [chunks, setChunks] = useState<RemediationLogChunk[]>([])
  const [legacyLogTail, setLegacyLogTail] = useState<string>('')
  const [loadingLogs, setLoadingLogs] = useState(true)
  const [cancelling, setCancelling] = useState(false)
  const [copiedWorkspace, setCopiedWorkspace] = useState(false)
  const [showAllFindings, setShowAllFindings] = useState(false)
  const [now, setNow] = useState(() => Date.now())

  const nextSeqRef = useRef(0)
  const runIdRef = useRef(id)

  const fetchIncrementalLogs = useCallback(async (runId: string) => {
    const afterSeq = nextSeqRef.current
    try {
      const res = await fetchRemediationLogsApi(runId, afterSeq)
      if (runIdRef.current !== runId) return
      if (res.chunks.length > 0) {
        setChunks((prev) => {
          const existing = new Set(prev.map((c) => c.seq))
          const fresh = res.chunks.filter((c) => !existing.has(c.seq))
          if (fresh.length === 0) return prev
          return [...prev, ...fresh].sort((a, b) => a.seq - b.seq)
        })
        nextSeqRef.current = Math.max(nextSeqRef.current, res.nextSeq)
        setLegacyLogTail('')
      } else if (afterSeq === 0 && res.legacyLogTail) {
        setLegacyLogTail(res.legacyLogTail)
      }
    } catch {
      // keep currently displayed logs on transient polling errors
    } finally {
      if (runIdRef.current === runId) {
        setLoadingLogs(false)
      }
    }
  }, [])

  // Reset per-run state if navigating directly between two different run IDs.
  useEffect(() => {
    runIdRef.current = id
    nextSeqRef.current = 0
  }, [id])

  const isActive = run ? ACTIVE_STATUSES.has(run.status) : true

  useEffect(() => {
    if (!id) return
    let active = true

    const refresh = async () => {
      try {
        const full = await fetchRemediationDetailApi(id)
        if (!active) return
        setRun(full)
        setError(null)
        setNow(Date.now())
      } catch (err) {
        if (active) {
          setError(err instanceof Error ? err.message : 'Failed to load agent run')
        }
      } finally {
        if (active) setLoadingRun(false)
      }
      if (active) {
        await fetchIncrementalLogs(id)
      }
    }

    void refresh()
    const timer = isActive ? window.setInterval(() => void refresh(), POLL_MS) : undefined
    return () => {
      active = false
      window.clearInterval(timer)
    }
  }, [id, remediationTick, isActive, fetchIncrementalLogs])

  const runningClock = Boolean(run?.startedAt && !run.finishedAt)
  useEffect(() => {
    if (!runningClock) return
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [runningClock])

  const logText = useMemo(() => {
    if (chunks.length > 0) return chunks.map((c) => c.content).join('')
    if (legacyLogTail) return legacyLogTail
    return run?.logTail ?? ''
  }, [chunks, legacyLogTail, run?.logTail])

  const isLegacyTail = chunks.length === 0 && Boolean(legacyLogTail || run?.logTail)

  const project = run ? myProjects.find((p) => p.id === run.projectId) : undefined
  const canCancel = Boolean(run && ACTIVE_STATUSES.has(run.status) && project && hasRole(me, project, 'maintainer'))

  const handleCancel = async () => {
    if (!run) return
    setCancelling(true)
    try {
      const updated = await cancelRemediationApi(run.id)
      setRun(updated)
      toast.success('Agent run cancelled')
      notifyRemediationChange()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to cancel run')
    } finally {
      setCancelling(false)
    }
  }

  const handleCopyWorkspace = async () => {
    if (!run?.workspacePath) return
    await copyToClipboard(run.workspacePath)
    setCopiedWorkspace(true)
    toast.success('Workspace path copied')
    window.setTimeout(() => setCopiedWorkspace(false), 1800)
  }

  const fromItems: BreadcrumbItem[] = stateFrom?.length ? stateFrom : [{ label: 'Agent runs', to: '/agent-runs' }]

  if (loadingRun && !run) {
    return (
      <>
        <Breadcrumb items={[...fromItems, { label: 'Run details' }]} />
        <Card className="py-0">
          <Empty>Loading agent run…</Empty>
        </Card>
      </>
    )
  }

  if (!run) {
    return (
      <>
        <Breadcrumb items={[...fromItems, { label: 'Run details' }]} />
        <Note tone="warn">{error ?? 'Remediation run not found.'}</Note>
        <Button variant="outline" size="sm" asChild>
          <Link to="/agent-runs">Back to agent runs</Link>
        </Button>
      </>
    )
  }

  const scope = runScopeLabel(run)
  const fileName = `${run.projectName.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}-${run.id.slice(0, 8)}.log`
  const cliLabel = formatAgentCli(run.agentPreset, run.agentCliBinary)
  const headerUsage = formatUsageSummary(run.usage)
  const headerUsageBreakdown = formatUsageBreakdown(run.usage)

  return (
    <div key={run.id} className="min-w-0 space-y-4">
      <div>
        <Breadcrumb items={[...fromItems, { label: `${run.projectName} · ${scope}` }]} />

        <PageHeader
          title={
            <span className="flex flex-wrap items-center gap-2.5">
              <span>{run.projectName}</span>
              <span className="font-normal text-muted-foreground">· {scope}</span>
              <RemediationRunStatusTag status={run.status} />
            </span>
          }
          actions={
            <>
              {run.prUrl && (
                <Button size="sm" asChild>
                  <a href={run.prUrl} target="_blank" rel="noreferrer">
                    <GitPullRequestIcon data-icon="inline-start" />
                    {run.prNumber ? `PR #${run.prNumber}` : 'Open PR'}
                    <ExternalLinkIcon className="size-3 opacity-80" />
                  </a>
                </Button>
              )}
              {canCancel && (
                <Button variant="outline" size="sm" disabled={cancelling} onClick={() => void handleCancel()}>
                  {cancelling ? <Spinner data-icon="inline-start" /> : <XCircleIcon data-icon="inline-start" />}
                  Cancel run
                </Button>
              )}
              <Button variant="outline" size="sm" asChild>
                <Link to={`/projects/${run.projectId}/vulnerabilities`}>Open project</Link>
              </Button>
            </>
          }
        >
          <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-muted-foreground">
            <span className="inline-flex flex-wrap items-center gap-1.5">
              <BotIcon className="size-3.5 shrink-0" />
              <span className="font-medium text-foreground">{run.agentProfileName ?? 'Coding agent'}</span>
              {cliLabel && <Tag tone="neutral">{cliLabel}</Tag>}
              {run.agentModel && <Mono className="text-[11.5px]">{run.agentModel}</Mono>}
            </span>

            {headerUsage && (
              <span className="inline-flex items-center gap-1.5 tabular-nums" title={headerUsageBreakdown}>
                <CoinsIcon className="size-3.5 shrink-0" />
                <span className="font-mono text-[11.5px] text-foreground">{headerUsage}</span>
              </span>
            )}

            <span className="inline-flex items-center gap-1.5">
              <GitBranchIcon className="size-3.5 shrink-0" />
              <Mono className="text-[11.5px] text-foreground">{run.branchName}</Mono>
              {run.baseBranch && (
                <>
                  <span>→</span>
                  <Mono className="text-[11.5px]">{run.baseBranch}</Mono>
                </>
              )}
            </span>

            <span
              className="inline-flex items-center gap-1.5"
              title={`Triggered ${formatDateTime(run.createdAt)}${run.startedAt ? ` · started ${formatDateTime(run.startedAt)}` : ''}${run.finishedAt ? ` · finished ${formatDateTime(run.finishedAt)}` : ''}`}
            >
              <ClockIcon className="size-3.5 shrink-0" />
              <span>{relativeTime(run.createdAt)}</span>
              <span>·</span>
              <span className="font-mono tabular-nums text-foreground">{formatRunDuration(run, now)}</span>
            </span>

            {run.triggeredByName && (
              <span className="inline-flex items-center gap-1.5">
                <UserIcon className="size-3.5 shrink-0" />
                <span>by {run.triggeredByName}</span>
              </span>
            )}
          </div>
        </PageHeader>
      </div>

      {error && (
        <Note tone="warn" className="mb-0">
          Unable to refresh run details ({error}).
        </Note>
      )}

      {run.prUrl && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ok-border bg-ok-soft px-3.5 py-2.5 text-xs text-ok-text">
          <span>Pull request opened successfully{run.commitSha ? ` from commit ${run.commitSha.slice(0, 7)}` : ''}.</span>
          <a href={run.prUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-semibold underline">
            {run.prNumber ? `PR #${run.prNumber}` : run.prUrl}
            <ExternalLinkIcon className="size-3" />
          </a>
        </div>
      )}

      {run.errorMessage && (
        <div className="rounded-lg border border-danger-border bg-danger-soft px-3.5 py-2.5 text-xs wrap-anywhere text-danger-text">
          <b>Error:</b> {run.errorMessage}
        </div>
      )}

      {run.workspacePath && (
        <div className="flex min-w-0 items-center justify-between gap-2 rounded-lg border bg-subtle/40 px-3 py-1.5 text-xs">
          <div className="flex min-w-0 items-center gap-2 text-muted-foreground">
            <FolderIcon className="size-3.5 shrink-0" />
            <span className="shrink-0 font-medium">Workspace</span>
            <Mono className="min-w-0 truncate text-[11.5px] text-foreground" title={run.workspacePath}>
              {run.workspacePath}
            </Mono>
          </div>
          <button
            type="button"
            onClick={() => void handleCopyWorkspace()}
            className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-muted-foreground transition-colors hover:bg-hover hover:text-foreground"
          >
            {copiedWorkspace ? <CheckIcon className="size-3" /> : <CopyIcon className="size-3" />}
            {copiedWorkspace ? 'Copied' : 'Copy'}
          </button>
        </div>
      )}

      {run.findings && run.findings.length > 0 && (
        <div className="overflow-hidden rounded-xl border bg-card shadow-xs">
          <div className="flex items-center justify-between gap-2 border-b bg-subtle/40 px-4 py-2 text-xs">
            <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
              <ShieldAlertIcon className="size-3.5 text-muted-foreground" />
              Target vulnerabilities ({run.findings.length})
            </span>
            {run.findings.length > 5 && (
              <button
                type="button"
                onClick={() => setShowAllFindings((v) => !v)}
                className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-primary hover:underline"
              >
                {showAllFindings ? 'Show fewer' : `Show all ${run.findings.length}`}
                <ChevronRightIcon className={`size-3.5 transition-transform ${showAllFindings ? 'rotate-90' : ''}`} />
              </button>
            )}
          </div>
          <div className="divide-y">
            {(showAllFindings ? run.findings : run.findings.slice(0, 5)).map((f) => (
              <Link
                key={f.id}
                to={`/vulnerabilities/${f.id}`}
                state={{ from: [...fromItems, { label: `${run.projectName} · ${scope}`, to: `/agent-runs/${run.id}` }] }}
                className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-xs transition-colors hover:bg-hover/70"
              >
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <SeverityTag sev={f.severity} compact />
                  {f.inKev && <KevTag />}
                  <Mono className="font-semibold text-foreground">{f.advisoryId}</Mono>
                  <span className="min-w-0 truncate text-muted-foreground">{f.title}</span>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Mono className="text-[11px] text-muted-foreground">
                    {f.packageName}@{f.packageVersion}
                    {f.fixedVersion ? ` → ${f.fixedVersion}` : ''}
                  </Mono>
                  <StatusTag status={f.status} />
                </div>
              </Link>
            ))}
          </div>
        </div>
      )}

      {!logText && !run.summary && !run.report && (
        <Card className="py-0">
          <Empty>
            {loadingLogs ? (
              <span className="inline-flex items-center gap-2">
                <Spinner className="size-3.5" /> Loading worker logs…
              </span>
            ) : run.status === 'queued' ? (
              'Waiting for a Warden worker to pick up this run.'
            ) : isActive ? (
              'No agent output yet. New activity will appear automatically as the agent works.'
            ) : (
              'No CLI output captured for this run.'
            )}
          </Empty>
        </Card>
      )}

      {(logText || run.summary || run.report || run.promptSnapshot) && (
        <AgentLogViewer
          logText={logText}
          isActive={isActive}
          loading={loadingLogs}
          isLegacyTail={isLegacyTail}
          logTruncated={Boolean(run.logTruncated)}
          usage={run.usage}
          summary={run.summary}
          report={run.report}
          promptSnapshot={run.promptSnapshot}
          fileName={fileName}
        />
      )}
    </div>
  )
}
