import { useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router'
import { BotIcon, GitPullRequestIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { FilterSelect } from '@/components/filter-select'
import { Field, Mono, Note } from '@/components/page'
import { fetchAgentProfilesApi, fetchGitCredentialsApi, triggerRemediationApi } from '@/lib/api'
import { useSession } from '@/providers/session'
import type { AgentProfile, GitCredential, Project, RemediationRun } from '@/types/domain'

export type RemediationAgentTarget =
  | {
      project: Project
      scopeType: 'finding' | 'package'
      findingId: string
      packageName: string
      version: string
      targetFix: string
      advisoryLabel: string
    }
  | {
      project: Project
      scopeType: 'project'
      findingCount: number
      packageCount: number
    }

export function RemediationAgentDialog({
  target,
  onClose,
  onTriggered,
}: {
  target: RemediationAgentTarget | null
  onClose: () => void
  onTriggered?: (run: RemediationRun) => void
}) {
  return (
    <Dialog open={target !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
        {target && (
          <RemediationAgentForm
            key={`${target.project.id}:${target.scopeType === 'project' ? '' : target.findingId}:${target.scopeType}`}
            target={target}
            onClose={onClose}
            onTriggered={onTriggered}
          />
        )}
      </DialogContent>
    </Dialog>
  )
}

function RemediationAgentForm({
  target,
  onClose,
  onTriggered,
}: {
  target: RemediationAgentTarget
  onClose: () => void
  onTriggered?: (run: RemediationRun) => void
}) {
  const { notifyRemediationChange } = useSession()
  const { project } = target

  const [profiles, setProfiles] = useState<AgentProfile[]>([])
  const [loadingProfiles, setLoadingProfiles] = useState(true)
  const [gitCredentials, setGitCredentials] = useState<GitCredential[] | null>(null)
  const [loadingCredentials, setLoadingCredentials] = useState(true)
  const [agentProfileId, setAgentProfileId] = useState<string>('')
  const [baseBranch, setBaseBranch] = useState(project.defaultBaseBranch ?? '')
  const [openAsDraft, setOpenAsDraft] = useState(project.openPrAsDraft ?? true)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    let active = true
    fetchAgentProfilesApi()
      .then((list) => {
        if (!active) return
        const enabled = list.filter((ap) => ap.enabled)
        setProfiles(enabled)
        const preferred =
          enabled.find((ap) => ap.id === project.defaultAgentProfileId) ??
          enabled.find((ap) => ap.isDefault) ??
          enabled[0]
        if (preferred) setAgentProfileId(preferred.id)
      })
      .catch((err) => {
        if (active) toast.error(err instanceof Error ? err.message : 'Failed to load coding agents')
      })
      .finally(() => {
        if (active) setLoadingProfiles(false)
      })
    return () => {
      active = false
    }
  }, [project.defaultAgentProfileId])

  useEffect(() => {
    let active = true
    fetchGitCredentialsApi()
      .then((res) => {
        if (active) setGitCredentials(res.credentials)
      })
      .catch(() => {
        // Fall back to server-side validation on transient credential fetch errors.
      })
      .finally(() => {
        if (active) setLoadingCredentials(false)
      })
    return () => {
      active = false
    }
  }, [])

  const hasRepo = Boolean(project.repoRef?.trim())
  const effectiveCredentialId = project.remediationGitCredentialId || project.gitCredentialId
  const hasWriteCredential =
    gitCredentials === null
      ? true
      : Boolean(
          effectiveCredentialId &&
            gitCredentials.some((c) => c.id === effectiveCredentialId && c.accessScope === 'read_write'),
        )
  const canSubmit =
    hasRepo &&
    hasWriteCredential &&
    profiles.length > 0 &&
    Boolean(agentProfileId) &&
    !loadingProfiles &&
    !loadingCredentials &&
    !submitting
  const selectedAgent = profiles.find((ap) => ap.id === agentProfileId)
  const branchPrefix = project.branchPrefix || 'warden/fix-'

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!canSubmit) return
    setSubmitting(true)
    try {
      const res = await triggerRemediationApi(project.id, {
        scopeType: target.scopeType,
        findingId: target.scopeType === 'project' ? undefined : target.findingId,
        agentProfileId,
        baseBranch: baseBranch.trim() || null,
        openAsDraft,
      })
      notifyRemediationChange()
      toast.success(`Agent fix queued on branch ${res.run.branchName}`)
      onTriggered?.(res.run)
      onClose()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to trigger coding agent')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-4">
      <DialogHeader className="flex-row items-start gap-3">
        <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-brand-soft text-primary [&_svg]:size-5">
          <BotIcon />
        </div>
        <div className="grid gap-1">
          <DialogTitle>Fix with coding agent</DialogTitle>
          <DialogDescription className="text-[12.5px]">
            Queue a remediation run on the Warden worker. It creates an isolated Git worktree in{' '}
            <Mono className="text-[11.5px]">~/.warden/</Mono>, runs the selected CLI, and opens a GitHub pull request.
          </DialogDescription>
        </div>
      </DialogHeader>

      <div className="rounded-md border bg-subtle/40 px-3.5 py-2.5 text-[12.5px]">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="font-semibold text-foreground">{project.name}</span>
          {project.repoRef && <Mono className="text-[11.5px] text-muted-foreground">{project.repoRef}</Mono>}
        </div>
        <div className="mt-1 text-muted-foreground">
          {target.scopeType === 'project' ? (
            <>
              All {target.findingCount} open {target.findingCount === 1 ? 'vulnerability' : 'vulnerabilities'} across{' '}
              {target.packageCount} {target.packageCount === 1 ? 'package' : 'packages'}, fixed in one pull request.
            </>
          ) : (
            <>
              <Mono className="text-foreground">{target.packageName}</Mono> <Mono>{target.version}</Mono> →{' '}
              <Mono className="text-foreground">{target.targetFix}</Mono> · {target.advisoryLabel}
            </>
          )}
        </div>
      </div>

      {!hasRepo && (
        <Note tone="warn" className="mb-0">
          This project has no GitHub repository configured. Set it under{' '}
          <Link to={`/projects/${project.id}/settings`} onClick={onClose} className="font-medium text-primary hover:underline">
            Project → Settings
          </Link>
          .
        </Note>
      )}

      {!loadingCredentials && !hasWriteCredential && (
        <Note tone="warn" className="mb-0">
          Automated PRs need a <b>Read &amp; write</b> GitHub credential assigned under{' '}
          <Link to={`/projects/${project.id}/settings`} onClick={onClose} className="font-medium text-primary hover:underline">
            Project → Settings → Automated remediation
          </Link>
          . Create or update tokens in{' '}
          <Link to="/integrations/git-credentials" onClick={onClose} className="font-medium text-primary hover:underline">
            Integrations → Git credentials
          </Link>
          .
        </Note>
      )}

      {!loadingProfiles && profiles.length === 0 && (
        <Note tone="warn" className="mb-0">
          No enabled coding agent profiles found. Configure one under{' '}
          <Link to="/integrations/coding-agents" onClick={onClose} className="font-medium text-primary hover:underline">
            Integrations → Coding agents
          </Link>
          .
        </Note>
      )}

      <div>
        <Field label="Coding agent" htmlFor="trigger-agent-profile">
          {loadingProfiles ? (
            <div className="flex items-center gap-2 py-2 text-xs text-muted-foreground">
              <Spinner /> Loading coding agents…
            </div>
          ) : (
            <FilterSelect
              id="trigger-agent-profile"
              label="Coding agent"
              value={agentProfileId}
              onChange={setAgentProfileId}
              options={profiles.map((ap): [string, string] => [
                ap.id,
                ap.model ? `${ap.name} (${ap.binary} · ${ap.model})` : `${ap.name} (${ap.binary})`,
              ])}
            />
          )}
          {selectedAgent && (
            <p className="mt-1 text-[11.5px] text-muted-foreground">
              Invokes <Mono className="text-[11.5px]">{selectedAgent.binary}</Mono> with a{' '}
              {Math.round((project.remediationTimeoutSeconds ?? selectedAgent.timeoutSeconds) / 60)} min timeout
              {project.remediationTimeoutSeconds ? ' (project setting)' : ''}. Prompt is built on the server.
            </p>
          )}
        </Field>

        <Field label="Base branch (optional)" htmlFor="trigger-base-branch">
          <Input
            id="trigger-base-branch"
            placeholder="Default repository branch"
            value={baseBranch}
            onChange={(e) => setBaseBranch(e.target.value)}
          />
          <p className="mt-1 text-[11.5px] text-muted-foreground">
            New branch will be created with prefix <Mono className="text-[11.5px]">{branchPrefix}</Mono>.
          </p>
        </Field>

        <label className="inline-flex cursor-pointer items-center gap-2 text-[13px]">
          <Checkbox checked={openAsDraft} onCheckedChange={(v) => setOpenAsDraft(v === true)} />
          Open pull request as draft
        </label>
      </div>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={submitting}>
          Cancel
        </Button>
        <Button type="submit" disabled={!canSubmit}>
          {submitting ? <Spinner data-icon="inline-start" /> : <GitPullRequestIcon data-icon="inline-start" />}
          {submitting ? 'Queuing…' : 'Run agent & open PR'}
        </Button>
      </DialogFooter>
    </form>
  )
}
