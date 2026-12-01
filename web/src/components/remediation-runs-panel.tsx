import { useEffect, useState } from 'react'
import { ExternalLinkIcon, FileTextIcon, GitPullRequestIcon, XCircleIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Spinner } from '@/components/ui/spinner'
import { ListCard, Mono, Muted, Row, RowSide, RowTitle, SectionTitle } from '@/components/page'
import { Tag, type TagTone } from '@/components/tags'
import { cancelRemediationApi, fetchRemediationDetailApi, fetchRemediationsApi } from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import { useSession } from '@/providers/session'
import type { RemediationRun, RemediationStatus } from '@/types/domain'

const ACTIVE_STATUSES = new Set<RemediationStatus>(['queued', 'cloning', 'running', 'verifying', 'opening_pr'])

const STATUS_META: Record<RemediationStatus, { label: string; tone: TagTone }> = {
  queued: { label: 'Queued', tone: 'info' },
  cloning: { label: 'Cloning repo', tone: 'info' },
  running: { label: 'Agent running', tone: 'info' },
  verifying: { label: 'Verifying fix', tone: 'info' },
  opening_pr: { label: 'Opening PR', tone: 'info' },
  succeeded: { label: 'PR opened', tone: 'ok' },
  failed: { label: 'Failed', tone: 'danger' },
  cancelled: { label: 'Cancelled', tone: 'muted' },
}

function runScopeLabel(run: RemediationRun): string {
  if (run.scopeType === 'project') return 'All packages'
  const sep = run.packageKey.indexOf(':')
  return sep >= 0 ? run.packageKey.slice(sep + 1) : run.packageKey
}

export function RemediationRunsPanel({
  filter,
  canManage,
}: {
  filter: { findingId: string } | { projectId: string }
  canManage: boolean
}) {
  const findingId = 'findingId' in filter ? filter.findingId : undefined
  const projectId = 'projectId' in filter ? filter.projectId : undefined
  const { remediationTick, notifyRemediationChange } = useSession()
  const [runs, setRuns] = useState<RemediationRun[]>([])
  const [cancellingId, setCancellingId] = useState<string | null>(null)
  const [detailRun, setDetailRun] = useState<RemediationRun | null>(null)
  const [loadingDetail, setLoadingDetail] = useState(false)

  useEffect(() => {
    let active = true
    fetchRemediationsApi({ findingId, projectId, limit: 10 })
      .then((list) => {
        if (active) setRuns(list)
      })
      .catch(() => {
        // ignore transient errors
      })
    return () => {
      active = false
    }
  }, [findingId, projectId, remediationTick])

  const hasActive = runs.some((r) => ACTIVE_STATUSES.has(r.status))
  useEffect(() => {
    if (!hasActive) return
    let active = true
    const id = window.setInterval(() => {
      fetchRemediationsApi({ findingId, projectId, limit: 10 })
        .then((list) => {
          if (active) setRuns(list)
        })
        .catch(() => {
          // ignore transient errors
        })
    }, 4000)
    return () => {
      active = false
      window.clearInterval(id)
    }
  }, [hasActive, findingId, projectId])

  const handleCancel = async (run: RemediationRun) => {
    setCancellingId(run.id)
    try {
      await cancelRemediationApi(run.id)
      toast.success('Remediation run cancelled')
      notifyRemediationChange()
      const list = await fetchRemediationsApi({ findingId, projectId, limit: 10 })
      setRuns(list)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to cancel run')
    } finally {
      setCancellingId(null)
    }
  }

  const openDetails = async (run: RemediationRun) => {
    setDetailRun(run)
    setLoadingDetail(true)
    try {
      const full = await fetchRemediationDetailApi(run.id)
      setDetailRun(full)
    } catch {
      // keep summary version already in state
    } finally {
      setLoadingDetail(false)
    }
  }

  if (runs.length === 0) return null

  return (
    <>
      <SectionTitle>Automated remediation runs</SectionTitle>
      <ListCard>
        {runs.map((run) => {
          const meta = STATUS_META[run.status]
          const active = ACTIVE_STATUSES.has(run.status)
          return (
            <Row key={run.id}>
              <div className="min-w-0 flex-1">
                <RowTitle className="flex flex-wrap items-center gap-1.5">
                  <Tag tone={meta.tone} className="inline-flex items-center gap-1">
                    {active && <Spinner className="size-3" />}
                    {meta.label}
                  </Tag>
                  <span>{run.agentProfileName ?? 'Coding agent'}</span>
                  <span className="text-xs font-normal text-muted-foreground">· {runScopeLabel(run)}</span>
                  <Mono className="text-xs font-normal text-muted-foreground">{run.branchName}</Mono>
                </RowTitle>
                <Muted className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span>Triggered {formatDateTime(run.createdAt)}</span>
                  {run.triggeredByName && <span>· by {run.triggeredByName}</span>}
                  {run.workspacePath && (
                    <span className="truncate">
                      · <Mono className="text-[11px]">{run.workspacePath}</Mono>
                    </span>
                  )}
                </Muted>
                {run.errorMessage && run.status === 'failed' && (
                  <p className="mt-1 text-xs text-danger-text">{run.errorMessage}</p>
                )}
              </div>

              <RowSide className="flex-row flex-wrap items-center max-md:items-center">
                {run.prUrl && (
                  <Button variant="outline" size="sm" asChild>
                    <a href={run.prUrl} target="_blank" rel="noreferrer">
                      <GitPullRequestIcon data-icon="inline-start" />
                      {run.prNumber ? `PR #${run.prNumber}` : 'Open PR'}
                      <ExternalLinkIcon className="ml-1 size-3 opacity-70" />
                    </a>
                  </Button>
                )}
                <Button variant="ghost" size="sm" onClick={() => void openDetails(run)}>
                  <FileTextIcon className="size-3.5" />
                  Logs
                </Button>
                {active && canManage && (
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
              </RowSide>
            </Row>
          )
        })}
      </ListCard>

      <Dialog open={detailRun !== null} onOpenChange={(open) => !open && setDetailRun(null)}>
        <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
          {detailRun && (
            <>
              <DialogHeader>
                <DialogTitle className="flex flex-wrap items-center gap-2">
                  <span>Remediation run</span>
                  <Tag tone={STATUS_META[detailRun.status].tone}>{STATUS_META[detailRun.status].label}</Tag>
                </DialogTitle>
                <DialogDescription className="text-[12.5px]">
                  {detailRun.agentProfileName ?? 'Coding agent'} · branch <Mono>{detailRun.branchName}</Mono>
                  {detailRun.baseBranch ? (
                    <>
                      {' '}
                      → <Mono>{detailRun.baseBranch}</Mono>
                    </>
                  ) : null}
                </DialogDescription>
              </DialogHeader>

              <div className="grid gap-3 text-[13px]">
                {detailRun.workspacePath && (
                  <div>
                    <div className="mb-1 text-xs font-medium text-muted-foreground">Workspace</div>
                    <Mono className="block rounded-md border bg-subtle/40 px-2.5 py-1.5 text-xs break-all">
                      {detailRun.workspacePath}
                    </Mono>
                  </div>
                )}

                {detailRun.prUrl && (
                  <div className="flex items-center justify-between gap-2 rounded-md border border-ok-border bg-ok-soft px-3 py-2 text-xs text-ok-text">
                    <span>Pull request opened successfully.</span>
                    <a
                      href={detailRun.prUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 font-semibold underline"
                    >
                      {detailRun.prNumber ? `PR #${detailRun.prNumber}` : detailRun.prUrl}
                      <ExternalLinkIcon className="size-3" />
                    </a>
                  </div>
                )}

                {detailRun.errorMessage && (
                  <div className="rounded-md border border-danger-border bg-danger-soft px-3 py-2 text-xs text-danger-text">
                    <b>Error:</b> {detailRun.errorMessage}
                  </div>
                )}

                {detailRun.summary && (
                  <div>
                    <div className="mb-1 text-xs font-medium text-muted-foreground">Agent summary</div>
                    <pre className="max-h-48 overflow-auto rounded-md border bg-code p-3 font-mono text-xs whitespace-pre-wrap">
                      {detailRun.summary}
                    </pre>
                  </div>
                )}

                <div>
                  <div className="mb-1 flex items-center gap-2 text-xs font-medium text-muted-foreground">
                    <span>Worker log output</span>
                    {loadingDetail && <Spinner className="size-3" />}
                  </div>
                  {detailRun.logTail ? (
                    <pre className="max-h-72 overflow-auto rounded-md border bg-code p-3 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap">
                      {detailRun.logTail}
                    </pre>
                  ) : (
                    <p className="rounded-md border border-dashed px-3 py-4 text-center text-xs text-muted-foreground">
                      {ACTIVE_STATUSES.has(detailRun.status)
                        ? 'Waiting for the Warden worker to stream logs…'
                        : 'No CLI output captured for this run.'}
                    </p>
                  )}
                </div>
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </>
  )
}
