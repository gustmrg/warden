import { useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router'
import { z } from 'zod'
import { toast } from 'sonner'
import { CheckIcon, CopyIcon, InfoIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { Field, Mono, Note, PaddedCard, SectionTitle } from '@/components/page'
import { FilterSelect } from '@/components/filter-select'
import { SoonTag } from '@/components/tags'
import {
  collectProjectApi,
  createProjectTokenApi,
  fetchGitCredentialsApi,
  fetchProjectDetailApi,
  revokeProjectTokenApi,
  updateProjectApi,
} from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import { copyToClipboard } from '@/lib/remediation'
import { useSession } from '@/providers/session'
import { ProjectAlertsSection } from '@/pages/project/alerts-section'
import { ProjectRemediationSection } from '@/pages/project/remediation-section'
import { ProjectTargetsSection } from '@/pages/project/targets-section'
import type { CollectMode, GitCredential, Project, ProjectToken } from '@/types/domain'

interface ConfigForm {
  analyzeDependencies: boolean
  mode: CollectMode
  repoRef: string
  gitCredentialId: string
  frequency: string
  privatePatterns: string
  staleDays: string
}

const REPO_REF = /^([\w.-]+\/[\w.-]+|https:\/\/[^\s/]+\/\S+)$/
const NO_CREDENTIAL = '__none__'

const configSchema = z
  .object({
    mode: z.enum(['push', 'pull']),
    repoRef: z.string().trim(),
    privatePatterns: z.string().trim(),
  staleDays: z.coerce
    .number('Enter a number of days.')
    .int('Enter a whole number of days.')
    .min(1, 'Minimum is 1 day.')
    .max(365, 'Maximum is 365 days.'),
  })
  .refine((f) => f.mode === 'push' || REPO_REF.test(f.repoRef), {
    path: ['repoRef'],
    message: 'Pull mode needs owner/repo (GitHub) or an https URL.',
  })

const fromProject = (p: Project): ConfigForm => ({
  analyzeDependencies: true,
  mode: p.mode,
  repoRef: p.repoRef ?? '',
  gitCredentialId: p.gitCredentialId ?? NO_CREDENTIAL,
  frequency: String(p.interval),
  privatePatterns: p.privatePatterns,
  staleDays: String(p.staleDays),
})

export function ConfigTab({ project: p }: { project: Project }) {
  const { refresh } = useSession()
  const [saved, setSaved] = useState<ConfigForm>(() => fromProject(p))
  const [form, setForm] = useState<ConfigForm>(saved)
  const [staleDaysError, setStaleDaysError] = useState<string>()
  const [repoRefError, setRepoRefError] = useState<string>()
  const [collecting, setCollecting] = useState(false)
  const [saving, setSaving] = useState(false)
  const [tokens, setTokens] = useState<ProjectToken[]>([])
  const [gitCredentials, setGitCredentials] = useState<GitCredential[]>([])
  const [globalTokenConfigured, setGlobalTokenConfigured] = useState(false)
  const [newRawToken, setNewRawToken] = useState<string | null>(null)
  const [generatingToken, setGeneratingToken] = useState(false)
  const [revokingTokenId, setRevokingTokenId] = useState<string | null>(null)
  const [copiedWorkflow, setCopiedWorkflow] = useState(false)
  const [copiedUrl, setCopiedUrl] = useState(false)
  const onTailnet = window.location.hostname.endsWith('.ts.net')
  const wardenUrl = window.location.origin

  const loadTokens = async () => {
    try {
      const detail = await fetchProjectDetailApi(p.id)
      setTokens(detail.tokens)
    } catch {
      // ignore if offline
    }
  }

  useEffect(() => {
    void loadTokens()
  }, [p.id])

  useEffect(() => {
    fetchGitCredentialsApi()
      .then((res) => {
        setGitCredentials(res.credentials)
        setGlobalTokenConfigured(res.globalTokenConfigured)
      })
      .catch(() => {
        // ignore if user lacks permission or offline
      })
  }, [])

  const dirty = (Object.keys(form) as (keyof ConfigForm)[]).some((k) => form[k] !== saved[k])
  const set = <K extends keyof ConfigForm>(key: K, value: ConfigForm[K]) => setForm((f) => ({ ...f, [key]: value }))
  const mode = form.mode

  const save = async (e: FormEvent) => {
    e.preventDefault()
    const result = configSchema.safeParse(form)
    if (!result.success) {
      setStaleDaysError(result.error.issues.find((i) => i.path[0] === 'staleDays')?.message)
      setRepoRefError(result.error.issues.find((i) => i.path[0] === 'repoRef')?.message)
      return
    }

    const patterns = result.data.privatePatterns
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)

    setSaving(true)
    try {
      await updateProjectApi(p.id, {
        collectionMode: form.mode,
        repoRef: result.data.repoRef || null,
        gitCredentialId: form.gitCredentialId === NO_CREDENTIAL ? null : form.gitCredentialId,
        scanIntervalHours: Number(form.frequency) as 6 | 12 | 24,
        staleAfterDays: result.data.staleDays,
        privatePackagePatterns: patterns,
      })
      const next = {
        ...form,
        repoRef: result.data.repoRef,
        privatePatterns: patterns.join(', '),
        staleDays: String(result.data.staleDays),
      }
      setSaved(next)
      setForm(next)
      setStaleDaysError(undefined)
      setRepoRefError(undefined)
      await refresh()
      toast.success('Settings saved')
    } catch (err) {
      const msg = err instanceof Error ? err.message.replace(/^API error \(\d+\): /, '') : 'Failed to save settings'
      if (form.mode === 'pull' && err instanceof Error && err.message.startsWith('API error (400)')) {
        setRepoRefError(msg)
      }
      toast.error(msg)
    } finally {
      setSaving(false)
    }
  }

  const discard = () => {
    setForm(saved)
    setStaleDaysError(undefined)
    setRepoRefError(undefined)
  }

  const handleCollect = async () => {
    setCollecting(true)
    try {
      const res = await collectProjectApi(p.id)
      if (res.deduplicated) {
        toast.success(`Inventory unchanged (${res.commitSha.slice(0, 7)})`)
      } else {
        toast.success(
          `New snapshot from ${res.commitSha.slice(0, 7)}: ${res.componentsCount} components, ` +
            `${res.evaluation.findingsOpened} findings opened, ${res.evaluation.findingsResolved} resolved`,
        )
      }
      await refresh()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Collection failed')
      await refresh()
    } finally {
      setCollecting(false)
    }
  }

  const handleGenerateToken = async () => {
    setGeneratingToken(true)
    try {
      const res = await createProjectTokenApi(p.id, 'ci')
      setNewRawToken(res.token)
      await loadTokens()
      toast.success('New token generated')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to generate token')
    } finally {
      setGeneratingToken(false)
    }
  }

  const handleRevokeToken = async (tokenId: string) => {
    setRevokingTokenId(tokenId)
    try {
      await revokeProjectTokenApi(p.id, tokenId)
      await loadTokens()
      toast.success('Token revoked')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to revoke token')
    } finally {
      setRevokingTokenId(null)
    }
  }

  const activeTokens = tokens.filter((t) => !t.revokedAt)

  return (
    <>
      <PaddedCard>
        <form onSubmit={save} noValidate>
          <Field label="What to scan">
            <div className="flex flex-wrap gap-4">
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-[13.5px]">
                <Checkbox checked={form.analyzeDependencies} onCheckedChange={(v) => set('analyzeDependencies', v === true)} />{' '}
                Dependency vulnerabilities
              </label>
              <label className="inline-flex items-center gap-1.5 text-[13.5px] text-muted-foreground">
                <Checkbox disabled /> Leaked secrets <SoonTag />
              </label>
            </div>
          </Field>
          <Field label={<CollectionModeLabel />} htmlFor="collect-mode">
            <FilterSelect
              id="collect-mode"
              label="Collection mode"
              value={form.mode}
              onChange={(v) => set('mode', v as CollectMode)}
              options={[
                ['push', 'Push from CI'],
                ['pull', 'Pull from repository'],
              ]}
            />
          </Field>
          <Field label={mode === 'pull' ? 'Repository' : 'Repository (optional)'} htmlFor="repo-ref">
            <Input
              id="repo-ref"
              placeholder="e.g. username/my-api or https://gitlab.com/username/my-api"
              value={form.repoRef}
              onChange={(e) => set('repoRef', e.target.value)}
              aria-invalid={!!repoRefError}
            />
            {repoRefError && <p className="mt-1.25 text-[11.5px] text-danger-text">{repoRefError}</p>}
          </Field>
          {mode === 'pull' && (
            <Field label="GitHub credential" htmlFor="git-credential">
              <FilterSelect
                id="git-credential"
                label="GitHub credential"
                value={form.gitCredentialId}
                onChange={(v) => set('gitCredentialId', v)}
                options={[
                  [
                    NO_CREDENTIAL,
                    globalTokenConfigured
                      ? 'Server default (GITHUB_TOKEN)'
                      : 'None (public repo or server default)',
                  ],
                  ...gitCredentials.map((c): [string, string] => [c.id, `${c.name} (${c.tokenHint})`]),
                ]}
              />
              <p className="mt-1.25 text-[11.5px] text-muted-foreground">
                Used only when cloning from <Mono className="text-[11.5px]">github.com</Mono>. Manage reusable tokens in{' '}
                <Link to="/integrations/git-credentials" className="text-primary hover:underline">
                  Integrations → Git credentials
                </Link>
                .
              </p>
            </Field>
          )}
          <Field label="Re-evaluation frequency" htmlFor="frequency">
            <FilterSelect
              id="frequency"
              label="Re-evaluation frequency"
              value={form.frequency}
              onChange={(v) => set('frequency', v)}
              options={[
                ['6', 'Every 6 hours'],
                ['12', 'Every 12 hours'],
                ['24', 'Every 24 hours'],
              ]}
            />
          </Field>
          <Field label="Private package patterns ignored when querying OSV (comma-separated)" htmlFor="private-patterns">
            <Input
              id="private-patterns"
              placeholder="e.g. @my-org/*, Company.*"
              value={form.privatePatterns}
              onChange={(e) => set('privatePatterns', e.target.value)}
            />
          </Field>
          <Field label="Alert stale inventory after (days)" htmlFor="stale-days">
            <Input
              id="stale-days"
              type="number"
              min={1}
              max={365}
              value={form.staleDays}
              onChange={(e) => set('staleDays', e.target.value)}
              aria-invalid={!!staleDaysError}
              className="w-32"
            />
            {staleDaysError && <p className="mt-1.25 text-[11.5px] text-danger-text">{staleDaysError}</p>}
          </Field>

          <div className="flex flex-wrap items-center gap-2 border-t pt-4">
            <Button type="submit" size="lg" disabled={!dirty || saving}>
              {saving && <Spinner data-icon="inline-start" />}
              {saving ? 'Saving...' : 'Save changes'}
            </Button>
            <Button type="button" variant="outline" size="lg" disabled={!dirty || saving} onClick={discard}>
              Discard
            </Button>
            {dirty && <span className="text-xs text-muted-foreground">You have unsaved changes.</span>}
          </div>
        </form>
      </PaddedCard>

      <ProjectRemediationSection key={p.id} project={p} gitCredentials={gitCredentials} />

      <ProjectTargetsSection project={p} />

      <ProjectAlertsSection project={p} />

      {saved.mode === 'pull' && (
        <>
          <SectionTitle>Repository Pull</SectionTitle>
          <PaddedCard>
            <Note>
              On every scheduled cycle, Warden clones <Mono>{saved.repoRef}</Mono> (default branch) with Trivy, builds the
              dependency inventory and discards the clone. Private GitHub repositories need a GitHub credential selected
              above or a global <Mono>GITHUB_TOKEN</Mono> configured on the server.
            </Note>
            {p.lastPullError && (
              <Note tone="warn" className="mt-3 mb-0">
                <b>Last pull failed</b>
                {p.lastPullAttemptAt && <> ({formatDateTime(p.lastPullAttemptAt)})</>}: {p.lastPullError}
              </Note>
            )}
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="mt-3"
              onClick={handleCollect}
              disabled={collecting || dirty}
            >
              {collecting && <Spinner data-icon="inline-start" />}
              {collecting ? 'Collecting...' : 'Collect now'}
            </Button>
          </PaddedCard>
        </>
      )}

      {mode === 'push' && (
        <>
          <SectionTitle>SBOM Push Setup</SectionTitle>
          <PaddedCard>
            <Note>In push mode, Warden never accesses your repository. Your CI (or a local command) generates the dependency inventory with Trivy (JSON report, or a CycloneDX SBOM) and posts it here.</Note>
            {newRawToken && (
              <Note tone="ok">
                <b>New token (copy now, shown once):</b>
                <Mono className="mt-1 block font-bold break-all select-all">{newRawToken}</Mono>
                <span className="mt-1 block text-xs">
                  Store it in your repository as the <Mono>WARDEN_TOKEN</Mono> Actions secret, then revoke the old one.
                </span>
              </Note>
            )}

            <div className="mt-4">
              <div className="mb-2 flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <h3 className="text-[13px] font-semibold">Project tokens</h3>
                  <p className="text-xs text-muted-foreground">
                    Your CI authenticates with one of these when sending the inventory, so Warden knows it belongs to this
                    project. Save it in the repository as the <Mono>WARDEN_TOKEN</Mono> secret used by the workflow below.
                  </p>
                </div>
                <Button type="button" variant="outline" size="sm" onClick={handleGenerateToken} disabled={generatingToken}>
                  {generatingToken && <Spinner data-icon="inline-start" />}
                  Generate new token
                </Button>
              </div>
              {activeTokens.length === 0 ? (
                <p className="rounded-md border border-dashed px-3 py-4 text-center text-[13px] text-muted-foreground">
                  No active tokens.
                </p>
              ) : (
                <div className="divide-y rounded-md border">
                  {activeTokens.map((t) => (
                    <div key={t.id} className="flex flex-wrap items-center gap-x-3 gap-y-2 px-3 py-2.5">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-baseline gap-x-2">
                          <Mono className="font-semibold">{t.tokenPrefix}••••••••</Mono>
                          <span className="text-[13px] wrap-anywhere">{t.name}</span>
                        </div>
                        <div className="text-xs text-muted-foreground">
                          Last used: {t.lastUsedAt ? formatDateTime(t.lastUsedAt) : 'never'}
                        </div>
                      </div>
                      <Button
                        type="button"
                        variant="destructive"
                        size="sm"
                        onClick={() => handleRevokeToken(t.id)}
                        disabled={revokingTokenId !== null}
                      >
                        {revokingTokenId === t.id && <Spinner data-icon="inline-start" />}
                        {revokingTokenId === t.id ? 'Revoking...' : 'Revoke'}
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="mt-4 rounded-md border bg-subtle/40 px-3.5 py-3 text-xs">
              <div className="mb-2 font-semibold text-foreground">GitHub Actions secrets required</div>
              <ul className="m-0 grid gap-1.5 pl-4 text-muted-foreground list-disc">
                <li>
                  <Mono className="text-foreground">WARDEN_TOKEN</Mono> — one of the project tokens above.
                </li>
                <li className="flex flex-wrap items-center gap-1.5">
                  <span>
                    <Mono className="text-foreground">WARDEN_URL</Mono> —{' '}
                    <Mono className="text-foreground">{wardenUrl}</Mono>
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-6 px-2 text-[11px]"
                    onClick={async () => {
                      await copyToClipboard(wardenUrl)
                      setCopiedUrl(true)
                      toast.success('Warden URL copied')
                      window.setTimeout(() => setCopiedUrl(false), 2000)
                    }}
                  >
                    {copiedUrl ? <CheckIcon data-icon="inline-start" /> : <CopyIcon data-icon="inline-start" />}
                    {copiedUrl ? 'Copied' : 'Copy URL'}
                  </Button>
                </li>
                {onTailnet && (
                  <li>
                    <Mono className="text-foreground">TS_OAUTH_CLIENT_ID</Mono> and{' '}
                    <Mono className="text-foreground">TS_OAUTH_SECRET</Mono> — Tailscale OAuth client with{' '}
                    <b>Auth Keys: Write</b> restricted to <Mono>tag:warden-ci</Mono>.
                  </li>
                )}
              </ul>
            </div>

            <div className="mt-4 overflow-hidden rounded-md border bg-code">
              <div className="flex items-center justify-between gap-2 border-b bg-surface-subtle px-3.5 py-2">
                <Mono className="text-xs text-muted-foreground">.github/workflows/warden.yml</Mono>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={async () => {
                    await copyToClipboard(ciSnippet(p))
                    setCopiedWorkflow(true)
                    toast.success('Workflow copied')
                    window.setTimeout(() => setCopiedWorkflow(false), 2000)
                  }}
                >
                  {copiedWorkflow ? <CheckIcon data-icon="inline-start" /> : <CopyIcon data-icon="inline-start" />}
                  {copiedWorkflow ? 'Copied' : 'Copy'}
                </Button>
              </div>
              <pre className="overflow-x-auto px-3.5 py-3 font-mono text-xs leading-normal">{ciSnippet(p)}</pre>
            </div>
          </PaddedCard>
        </>
      )}
    </>
  )
}

function CollectionModeLabel() {
  return (
    <span className="inline-flex items-center gap-1">
      Collection mode
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            aria-label="About collection modes"
            className="inline-flex text-muted-foreground transition-colors hover:text-foreground"
          >
            <InfoIcon className="size-3.5" />
          </button>
        </TooltipTrigger>
        <TooltipContent side="right" className="block max-w-72 space-y-1.5 py-2 leading-relaxed">
          <p>
            <b>Push from CI:</b> your pipeline generates the dependency inventory and sends it to Warden. Warden never
            accesses your code.
          </p>
          <p>
            <b>Pull from repository:</b> on every scheduled cycle Warden clones the repository, reads the manifests
            itself and discards the clone.
          </p>
        </TooltipContent>
      </Tooltip>
    </span>
  )
}

function ciSnippet(p: Project): string {
  // Warden servido só na tailnet: o runner entra como nó efêmero para alcançar a API
  const onTailnet = window.location.hostname.endsWith('.ts.net')
  const dotnetStep =
    p.ecosystems?.includes('NuGet')
      ? '\n      # Trivy only reads packages.lock.json for .NET; generate it if the repo does not commit one\n      - run: dotnet restore --use-lock-file\n'
      : ''
  const tailscaleStep = onTailnet
    ? `
      # Ephemeral tailnet node; needs a Tailscale OAuth client allowed to use tag:warden-ci
      - name: Connect to tailnet
        uses: tailscale/github-action@v4
        with:
          oauth-client-id: \${{ secrets.TS_OAUTH_CLIENT_ID }}
          oauth-secret: \${{ secrets.TS_OAUTH_SECRET }}
          tags: tag:warden-ci
`
    : ''
  return `# .github/workflows/warden.yml
name: Warden

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: warden-inventory
  cancel-in-progress: true

jobs:
  inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4${dotnetStep}
      - name: Generate inventory
        run: |
          docker run --rm -v "$PWD":/src:ro aquasec/trivy:0.58.1 fs \\
            --quiet --scanners "" --include-dev-deps --list-all-pkgs \\
            --format json /src > inventory.json
${tailscaleStep}
      - name: Send inventory
        env:
          WARDEN_URL: \${{ secrets.WARDEN_URL }}
          WARDEN_TOKEN: \${{ secrets.WARDEN_TOKEN }}
        run: |
          curl -fsS --max-time 300 -X POST "\${WARDEN_URL%/}/api/v1/ingest" \\
            -H "Content-Type: application/json" \\
            -H "Authorization: Bearer $WARDEN_TOKEN" \\
            -H "X-Commit: \${{ github.sha }}" \\
            --data-binary @inventory.json`
}
