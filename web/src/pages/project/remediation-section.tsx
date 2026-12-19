import { useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { FilterSelect } from '@/components/filter-select'
import { Field, Mono, Note, PaddedCard, SectionTitle } from '@/components/page'
import { MAX_AGENT_TIMEOUT_MINUTES } from '@/lib/agent-command'
import { fetchAgentProfilesApi, updateProjectApi } from '@/lib/api'
import { useSession } from '@/providers/session'
import type { AgentProfile, GitCredential, Project } from '@/types/domain'

const NO_VALUE = '__none__'

interface RemediationForm {
  remediationGitCredentialId: string
  defaultAgentProfileId: string
  defaultBaseBranch: string
  branchPrefix: string
  openPrAsDraft: boolean
  timeoutMinutes: string
}

const fromProject = (p: Project): RemediationForm => ({
  remediationGitCredentialId: p.remediationGitCredentialId ?? NO_VALUE,
  defaultAgentProfileId: p.defaultAgentProfileId ?? NO_VALUE,
  defaultBaseBranch: p.defaultBaseBranch ?? '',
  branchPrefix: p.branchPrefix || 'warden/fix-',
  openPrAsDraft: p.openPrAsDraft ?? true,
  timeoutMinutes: p.remediationTimeoutSeconds ? String(Math.round(p.remediationTimeoutSeconds / 60)) : '',
})

export function ProjectRemediationSection({
  project: p,
  gitCredentials,
}: {
  project: Project
  gitCredentials: GitCredential[]
}) {
  const { refresh } = useSession()
  const [saved, setSaved] = useState<RemediationForm>(() => fromProject(p))
  const [form, setForm] = useState<RemediationForm>(saved)
  const [profiles, setProfiles] = useState<AgentProfile[]>([])
  const [saving, setSaving] = useState(false)
  const [branchError, setBranchError] = useState<string>()
  const [prefixError, setPrefixError] = useState<string>()
  const [timeoutError, setTimeoutError] = useState<string>()

  useEffect(() => {
    fetchAgentProfilesApi()
      .then(setProfiles)
      .catch(() => {
        // ignore if user lacks permission or offline
      })
  }, [])

  const writeCredentials = gitCredentials.filter((c) => c.accessScope === 'read_write')
  const pullCredential = gitCredentials.find((c) => c.id === p.gitCredentialId)
  const pullCredentialCanWrite = pullCredential?.accessScope === 'read_write'
  const enabledProfiles = profiles.filter((ap) => ap.enabled)
  const orgDefaultAgent = enabledProfiles.find((ap) => ap.isDefault)
  const dirty = (Object.keys(form) as (keyof RemediationForm)[]).some((k) => form[k] !== saved[k])

  const handleSave = async (e: FormEvent) => {
    e.preventDefault()
    const baseBranch = form.defaultBaseBranch.trim()
    const prefix = form.branchPrefix.trim()

    if (!prefix || !/^[A-Za-z0-9._/-]+$/.test(prefix) || prefix.startsWith('-') || prefix.startsWith('/') || prefix.includes('..')) {
      setPrefixError('Use a valid Git branch prefix such as warden/fix-.')
      return
    }
    if (baseBranch && (/\s/.test(baseBranch) || baseBranch.startsWith('-') || baseBranch.includes('..'))) {
      setBranchError('Enter a valid Git branch name or leave blank for the repository default.')
      return
    }
    const timeoutText = form.timeoutMinutes.trim()
    const timeoutMinutes = Number(timeoutText)
    if (timeoutText && (!Number.isInteger(timeoutMinutes) || timeoutMinutes < 1 || timeoutMinutes > MAX_AGENT_TIMEOUT_MINUTES)) {
      setTimeoutError(`Enter a whole number of minutes between 1 and ${MAX_AGENT_TIMEOUT_MINUTES}, or leave blank.`)
      return
    }
    setBranchError(undefined)
    setPrefixError(undefined)
    setTimeoutError(undefined)

    setSaving(true)
    try {
      await updateProjectApi(p.id, {
        remediationGitCredentialId: form.remediationGitCredentialId === NO_VALUE ? null : form.remediationGitCredentialId,
        defaultAgentProfileId: form.defaultAgentProfileId === NO_VALUE ? null : form.defaultAgentProfileId,
        defaultBaseBranch: baseBranch || null,
        branchPrefix: prefix,
        openPrAsDraft: form.openPrAsDraft,
        remediationTimeoutSeconds: timeoutText ? timeoutMinutes * 60 : null,
      })
      const next: RemediationForm = {
        ...form,
        defaultBaseBranch: baseBranch,
        branchPrefix: prefix,
        timeoutMinutes: timeoutText,
      }
      setSaved(next)
      setForm(next)
      await refresh()
      toast.success('Automated remediation settings saved')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save remediation settings')
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <SectionTitle>Automated remediation</SectionTitle>
      <PaddedCard>
        <p className="mb-4 text-[13px] text-muted-foreground">
          Configure how the Warden worker clones this repository into <Mono>~/.warden/</Mono>, runs a coding agent CLI,
          and opens pull requests on GitHub.
        </p>

        {!p.repoRef && (
          <Note tone="warn">
            Set a GitHub <b>Repository</b> (<Mono>owner/repo</Mono> or <Mono>https://github.com/…</Mono>) above before
            running automated fixes.
          </Note>
        )}

        <form onSubmit={handleSave} noValidate>
          <Field label="GitHub write credential (for pushing branches and opening PRs)" htmlFor="rem-git-cred">
            <FilterSelect
              id="rem-git-cred"
              label="GitHub write credential"
              value={form.remediationGitCredentialId}
              onChange={(v) => setForm((f) => ({ ...f, remediationGitCredentialId: v }))}
              options={[
                [
                  NO_VALUE,
                  pullCredentialCanWrite
                    ? `Reuse project pull credential (${pullCredential.name})`
                    : 'None (automated PRs disabled)',
                ],
                ...writeCredentials.map((c): [string, string] => [c.id, `${c.name} (${c.tokenHint})`]),
              ]}
            />
            <p className="mt-1.25 text-[11.5px] text-muted-foreground">
              Only credentials with <b>Read &amp; write</b> permissions appear here. Manage tokens under{' '}
              <Link to="/integrations/git-credentials" className="text-primary hover:underline">
                Integrations → Git credentials
              </Link>
              .
            </p>
          </Field>

          <Field label="Default coding agent" htmlFor="rem-agent">
            <FilterSelect
              id="rem-agent"
              label="Default coding agent"
              value={form.defaultAgentProfileId}
              onChange={(v) => setForm((f) => ({ ...f, defaultAgentProfileId: v }))}
              options={[
                [
                  NO_VALUE,
                  orgDefaultAgent
                    ? `Organization default (${orgDefaultAgent.name})`
                    : 'Organization default (none set)',
                ],
                ...enabledProfiles.map((ap): [string, string] => [
                  ap.id,
                  ap.model ? `${ap.name} (${ap.binary} · ${ap.model})` : `${ap.name} (${ap.binary})`,
                ]),
              ]}
            />
            <p className="mt-1.25 text-[11.5px] text-muted-foreground">
              Pre-selected when triggering a fix on this project. Configure agent CLIs in{' '}
              <Link to="/integrations/coding-agents" className="text-primary hover:underline">
                Integrations → Coding agents
              </Link>
              .
            </p>
          </Field>

          <div className="grid grid-cols-2 gap-3 max-sm:grid-cols-1">
            <Field label="Base branch (optional)" htmlFor="rem-base-branch">
              <Input
                id="rem-base-branch"
                placeholder="Default repository branch"
                value={form.defaultBaseBranch}
                onChange={(e) => {
                  setForm((f) => ({ ...f, defaultBaseBranch: e.target.value }))
                  setBranchError(undefined)
                }}
                aria-invalid={!!branchError}
              />
              {branchError && <p className="mt-1.25 text-[11.5px] text-danger-text">{branchError}</p>}
            </Field>

            <Field label="Branch prefix" htmlFor="rem-branch-prefix">
              <Input
                id="rem-branch-prefix"
                placeholder="warden/fix-"
                value={form.branchPrefix}
                onChange={(e) => {
                  setForm((f) => ({ ...f, branchPrefix: e.target.value }))
                  setPrefixError(undefined)
                }}
                aria-invalid={!!prefixError}
              />
              {prefixError && <p className="mt-1.25 text-[11.5px] text-danger-text">{prefixError}</p>}
            </Field>
          </div>

          <Field label="Agent timeout in minutes (optional)" htmlFor="rem-timeout">
            <Input
              id="rem-timeout"
              type="number"
              inputMode="numeric"
              min={1}
              max={MAX_AGENT_TIMEOUT_MINUTES}
              placeholder="Use the coding agent's timeout"
              value={form.timeoutMinutes}
              onChange={(e) => {
                setForm((f) => ({ ...f, timeoutMinutes: e.target.value }))
                setTimeoutError(undefined)
              }}
              aria-invalid={!!timeoutError}
              className="max-w-60"
            />
            {timeoutError ? (
              <p className="mt-1.25 text-[11.5px] text-danger-text">{timeoutError}</p>
            ) : (
              <p className="mt-1.25 text-[11.5px] text-muted-foreground">
                Overrides the coding agent's timeout for runs on this project, for example a slow test suite or
                project-wide fixes. Leave blank to use the agent's value.
              </p>
            )}
          </Field>

          <Field label="Pull request behavior">
            <label className="inline-flex cursor-pointer items-center gap-2 text-[13.5px]">
              <Checkbox
                checked={form.openPrAsDraft}
                onCheckedChange={(v) => setForm((f) => ({ ...f, openPrAsDraft: v === true }))}
              />
              Open pull requests as draft by default
            </label>
          </Field>

          <div className="flex flex-wrap items-center gap-2 border-t pt-4">
            <Button type="submit" size="lg" disabled={!dirty || saving}>
              {saving && <Spinner data-icon="inline-start" />}
              {saving ? 'Saving…' : 'Save remediation settings'}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="lg"
              disabled={!dirty || saving}
              onClick={() => {
                setForm(saved)
                setBranchError(undefined)
                setPrefixError(undefined)
                setTimeoutError(undefined)
              }}
            >
              Discard
            </Button>
            {dirty && <span className="text-xs text-muted-foreground">You have unsaved changes.</span>}
          </div>
        </form>
      </PaddedCard>
    </>
  )
}
