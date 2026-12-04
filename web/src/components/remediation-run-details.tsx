import { useEffect, useRef, useState } from 'react'
import { ExternalLinkIcon } from 'lucide-react'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Spinner } from '@/components/ui/spinner'
import { Mono } from '@/components/page'
import { Tag } from '@/components/tags'
import { fetchRemediationDetailApi } from '@/lib/api'
import { ACTIVE_STATUSES, STATUS_META, isInProgress, runScopeLabel } from '@/lib/remediation-runs'
import { useSession } from '@/providers/session'
import type { RemediationRun, RemediationStatus } from '@/types/domain'

export function RemediationRunStatusTag({ status }: { status: RemediationStatus }) {
  const meta = STATUS_META[status]
  return (
    <Tag tone={meta.tone} className="inline-flex items-center gap-1">
      {isInProgress(status) && <Spinner className="size-3" />}
      {meta.label}
    </Tag>
  )
}

export function RemediationRunDetailsDialog({ run, onClose }: { run: RemediationRun | null; onClose: () => void }) {
  return (
    <Dialog open={run !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
        {run && <RunDetails key={run.id} summary={run} />}
      </DialogContent>
    </Dialog>
  )
}

function RunDetails({ summary }: { summary: RemediationRun }) {
  const { remediationTick } = useSession()
  const [run, setRun] = useState(summary)
  const [loading, setLoading] = useState(true)
  const isActive = ACTIVE_STATUSES.has(run.status)
  const logRef = useRef<HTMLPreElement>(null)
  const followLog = useRef(true)

  // Live events refresh the run; the interval covers a dropped event stream while the agent runs.
  useEffect(() => {
    let active = true
    const load = () =>
      fetchRemediationDetailApi(summary.id)
        .then((full) => {
          if (active) setRun(full)
        })
        .catch(() => {
          // keep the version already shown
        })
        .finally(() => {
          if (active) setLoading(false)
        })
    void load()
    const id = isActive ? window.setInterval(load, 4000) : undefined
    return () => {
      active = false
      window.clearInterval(id)
    }
  }, [summary.id, remediationTick, isActive])

  useEffect(() => {
    const el = logRef.current
    if (el && followLog.current) el.scrollTop = el.scrollHeight
  }, [run.logTail])

  return (
    <>
      <DialogHeader>
        <DialogTitle className="flex flex-wrap items-center gap-2">
          <span>Remediation run</span>
          <Tag tone={STATUS_META[run.status].tone}>{STATUS_META[run.status].label}</Tag>
        </DialogTitle>
        <DialogDescription className="text-[12.5px]">
          {run.projectName} · {runScopeLabel(run)} · {run.agentProfileName ?? 'Coding agent'}
          {run.agentModel ? <> (<Mono>{run.agentModel}</Mono>)</> : null} · branch{' '}
          <Mono>{run.branchName}</Mono>
          {run.baseBranch ? (
            <>
              {' '}
              → <Mono>{run.baseBranch}</Mono>
            </>
          ) : null}
        </DialogDescription>
      </DialogHeader>

      <div className="grid gap-3 text-[13px]">
        {run.workspacePath && (
          <div>
            <div className="mb-1 text-xs font-medium text-muted-foreground">Workspace</div>
            <Mono className="block rounded-md border bg-subtle/40 px-2.5 py-1.5 text-xs break-all">{run.workspacePath}</Mono>
          </div>
        )}

        {run.prUrl && (
          <div className="flex items-center justify-between gap-2 rounded-md border border-ok-border bg-ok-soft px-3 py-2 text-xs text-ok-text">
            <span>Pull request opened successfully.</span>
            <a href={run.prUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-semibold underline">
              {run.prNumber ? `PR #${run.prNumber}` : run.prUrl}
              <ExternalLinkIcon className="size-3" />
            </a>
          </div>
        )}

        {run.errorMessage && (
          <div className="rounded-md border border-danger-border bg-danger-soft px-3 py-2 text-xs text-danger-text">
            <b>Error:</b> {run.errorMessage}
          </div>
        )}

        {run.summary && (
          <div>
            <div className="mb-1 text-xs font-medium text-muted-foreground">Agent summary</div>
            <pre className="max-h-48 overflow-auto rounded-md border bg-code p-3 font-mono text-xs whitespace-pre-wrap">
              {run.summary}
            </pre>
          </div>
        )}

        <div>
          <div className="mb-1 flex items-center gap-2 text-xs font-medium text-muted-foreground">
            <span>Worker log output</span>
            {loading && <Spinner className="size-3" />}
          </div>
          {run.logTail ? (
            <pre
              ref={logRef}
              onScroll={(e) => {
                const el = e.currentTarget
                followLog.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24
              }}
              className="max-h-72 overflow-auto rounded-md border bg-code p-3 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap"
            >
              {run.logTail}
            </pre>
          ) : (
            <p className="rounded-md border border-dashed px-3 py-4 text-center text-xs text-muted-foreground">
              {run.status === 'queued'
                ? 'Waiting for a Warden worker to pick up this run.'
                : isActive
                  ? 'No agent output yet. The log updates every few seconds while the agent runs, but some CLIs only print when they finish.'
                  : 'No CLI output captured for this run.'}
            </p>
          )}
        </div>
      </div>
    </>
  )
}
