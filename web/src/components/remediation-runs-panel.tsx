import { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router'
import { ExternalLinkIcon, FileTextIcon, GitPullRequestIcon, XCircleIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { ListCard, Mono, Muted, Row, RowSide, RowTitle, SectionTitle, type BreadcrumbItem } from '@/components/page'
import { RemediationRunStatusTag } from '@/components/remediation-run-details'
import { Tag } from '@/components/tags'
import { cancelRemediationApi, fetchRemediationsApi } from '@/lib/api'
import {
  ACTIVE_STATUSES,
  formatAgentCli,
  formatUsageBreakdown,
  formatUsageSummary,
  runScopeLabel,
} from '@/lib/remediation-runs'
import { formatDateTime } from '@/lib/dates'
import { useSession } from '@/providers/session'
import type { RemediationRun } from '@/types/domain'

export function RemediationRunsPanel({
  filter,
  canManage,
}: {
  filter: { findingId: string } | { projectId: string }
  canManage: boolean
}) {
  const location = useLocation()
  const findingId = 'findingId' in filter ? filter.findingId : undefined
  const projectId = 'projectId' in filter ? filter.projectId : undefined
  const { remediationTick, notifyRemediationChange } = useSession()
  const [runs, setRuns] = useState<RemediationRun[]>([])
  const [cancellingId, setCancellingId] = useState<string | null>(null)
  const fromItems: BreadcrumbItem[] = [
    { label: findingId ? 'Vulnerability' : 'Project', to: location.pathname + location.search },
  ]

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

  if (runs.length === 0) return null

  return (
    <>
      <SectionTitle>Automated remediation runs</SectionTitle>
      <ListCard>
        {runs.map((run) => {
          const active = ACTIVE_STATUSES.has(run.status)
          const cliLabel = formatAgentCli(run.agentPreset, run.agentCliBinary)
          const usageSummary = formatUsageSummary(run.usage)
          const usageBreakdown = formatUsageBreakdown(run.usage)
          return (
            <Row key={run.id}>
              <div className="min-w-0 flex-1">
                <RowTitle className="flex flex-wrap items-center gap-1.5">
                  <RemediationRunStatusTag status={run.status} />
                  <span>{run.agentProfileName ?? 'Coding agent'}</span>
                  {cliLabel && <Tag tone="neutral">{cliLabel}</Tag>}
                  {run.agentModel && <Mono className="text-xs font-normal text-muted-foreground">{run.agentModel}</Mono>}
                  <span
                    className="text-xs font-normal text-muted-foreground"
                    title={run.scopeType === 'project' ? undefined : run.packageKey}
                  >
                    · {runScopeLabel(run)}
                    {projectId && run.scopeType !== 'project' && ` (${run.scopeType})`}
                  </span>
                  <Mono className="text-xs font-normal text-muted-foreground">{run.branchName}</Mono>
                </RowTitle>
                <Muted className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span>Triggered {formatDateTime(run.createdAt)}</span>
                  {run.triggeredByName && <span>· by {run.triggeredByName}</span>}
                  {usageSummary && (
                    <span className="font-mono text-[11px] tabular-nums" title={usageBreakdown}>
                      · {usageSummary}
                    </span>
                  )}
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
                <Button variant="ghost" size="sm" asChild>
                  <Link to={`/agent-runs/${run.id}`} state={{ run, from: fromItems }}>
                    <FileTextIcon className="size-3.5" />
                    Logs
                  </Link>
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
    </>
  )
}
