import { useEffect, useState, type FormEvent } from 'react'
import { z } from 'zod'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { DetailItem, DetailList, Field, LinkButton, Mono, Note, PaddedCard, SectionTitle } from '@/components/page'
import { FilterSelect } from '@/components/filter-select'
import { SoonTag } from '@/components/tags'
import {
  createProjectTokenApi,
  fetchProjectDetailApi,
  revokeProjectTokenApi,
  updateProjectApi,
} from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import { useSession } from '@/providers/session'
import type { CollectMode, Project, ProjectToken } from '@/types/domain'

interface ConfigForm {
  analyzeDependencies: boolean
  mode: CollectMode
  frequency: string
  privatePatterns: string
  staleDays: string
}

const configSchema = z.object({
  privatePatterns: z.string().trim(),
  staleDays: z.coerce
    .number('Enter a number of days.')
    .int('Enter a whole number of days.')
    .min(1, 'Minimum is 1 day.')
    .max(365, 'Maximum is 365 days.'),
})

const fromProject = (p: Project): ConfigForm => ({
  analyzeDependencies: true,
  mode: p.mode,
  frequency: String(p.interval),
  privatePatterns: p.privatePatterns,
  staleDays: String(p.staleDays),
})

export function ConfigTab({ project: p }: { project: Project }) {
  const { refresh } = useSession()
  const [saved, setSaved] = useState<ConfigForm>(() => fromProject(p))
  const [form, setForm] = useState<ConfigForm>(saved)
  const [staleDaysError, setStaleDaysError] = useState<string>()
  const [saving, setSaving] = useState(false)
  const [tokens, setTokens] = useState<ProjectToken[]>([])
  const [newRawToken, setNewRawToken] = useState<string | null>(null)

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

  const dirty = (Object.keys(form) as (keyof ConfigForm)[]).some((k) => form[k] !== saved[k])
  const set = <K extends keyof ConfigForm>(key: K, value: ConfigForm[K]) => setForm((f) => ({ ...f, [key]: value }))
  const mode = form.mode

  const save = async (e: FormEvent) => {
    e.preventDefault()
    const result = configSchema.safeParse(form)
    if (!result.success) {
      setStaleDaysError(result.error.issues.find((i) => i.path[0] === 'staleDays')?.message)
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
        scanIntervalHours: Number(form.frequency) as 6 | 12 | 24,
        staleAfterDays: result.data.staleDays,
        privatePackagePatterns: patterns,
      })
      const next = { ...form, privatePatterns: patterns.join(', '), staleDays: String(result.data.staleDays) }
      setSaved(next)
      setForm(next)
      setStaleDaysError(undefined)
      await refresh()
      toast.success('Settings saved')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save settings')
    } finally {
      setSaving(false)
    }
  }

  const discard = () => {
    setForm(saved)
    setStaleDaysError(undefined)
  }

  const handleGenerateToken = async () => {
    try {
      const res = await createProjectTokenApi(p.id, 'ci')
      setNewRawToken(res.token)
      await loadTokens()
      toast.success('New token generated')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to generate token')
    }
  }

  const handleRevokeToken = async (tokenId: string) => {
    try {
      await revokeProjectTokenApi(p.id, tokenId)
      await loadTokens()
      toast.success('Token revoked')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to revoke token')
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
          <Field label="Collection mode" htmlFor="collect-mode">
            <FilterSelect
              id="collect-mode"
              label="Collection mode"
              value={form.mode}
              onChange={(v) => set('mode', v as CollectMode)}
              options={[
                ['push', 'Push via CI — no code access'],
                ['pull', 'Direct repository access (Phase 4)'],
              ]}
            />
          </Field>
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
              {saving ? 'Saving...' : 'Save changes'}
            </Button>
            <Button type="button" variant="outline" size="lg" disabled={!dirty || saving} onClick={discard}>
              Discard
            </Button>
            {dirty && <span className="text-xs text-muted-foreground">You have unsaved changes.</span>}
          </div>
        </form>
      </PaddedCard>

      {mode === 'push' && (
        <>
          <SectionTitle>SBOM Push Setup</SectionTitle>
          <PaddedCard>
            <Note>In push mode, Warden never accesses your repository. Your CI (or a local command) generates the dependency inventory with Trivy (JSON report, or a CycloneDX SBOM) and posts it here.</Note>
            {newRawToken && (
              <Note tone="ok" className="mt-2.5">
                <b>New token (copy now, shown once):</b>{' '}
                <Mono className="select-all font-bold">{newRawToken}</Mono>
              </Note>
            )}
            <div className="mt-3">
              <DetailList>
                <DetailItem label="Active tokens">
                  {activeTokens.length === 0 ? (
                    <span className="text-muted-foreground">No active tokens.</span>
                  ) : (
                    <div className="space-y-1">
                      {activeTokens.map((t) => (
                        <div key={t.id}>
                          <Mono>{t.tokenPrefix}••••••••</Mono> ({t.name}) · last used:{' '}
                          {t.lastUsedAt ? formatDateTime(t.lastUsedAt) : 'never'} ·{' '}
                          <LinkButton onClick={() => handleRevokeToken(t.id)}>Revoke</LinkButton>
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="mt-2">
                    <Button type="button" variant="outline" size="sm" onClick={handleGenerateToken}>
                      Generate new token
                    </Button>
                  </div>
                </DetailItem>
              </DetailList>
            </div>
            <pre className="mt-3 overflow-x-auto rounded-md border bg-code px-3.5 py-3 font-mono text-xs leading-normal">
              {ciSnippet(p)}
            </pre>
          </PaddedCard>
        </>
      )}
    </>
  )
}

function ciSnippet(p: Project): string {
  const dotnetStep =
    p.eco === 'NuGet'
      ? '\n      # Trivy only reads packages.lock.json for .NET; generate it if the repo does not commit one\n      - run: dotnet restore --use-lock-file\n'
      : ''
  return `# .github/workflows/warden.yml
name: Warden
on:
  push:
    branches: [main]

jobs:
  inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4${dotnetStep}
      - name: Generate inventory
        run: |
          docker run --rm -v "$PWD":/src aquasec/trivy:0.58.1 fs \\
            --scanners "" --include-dev-deps --list-all-pkgs \\
            --format json /src > inventory.json

      - name: Send inventory
        run: |
          curl -fsS -X POST http://localhost:3001/api/v1/ingest \\
            -H "Content-Type: application/json" \\
            -H "Authorization: Bearer \${{ secrets.WARDEN_TOKEN }}" \\
            -H "X-Commit: \${{ github.sha }}" \\
            --data-binary @inventory.json`
}
