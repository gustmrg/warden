import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { CheckIcon, CopyIcon, Trash2Icon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Mono, Note, PaddedCard, SectionTitle } from '@/components/page'
import { FilterSelect } from '@/components/filter-select'
import { createSecretExceptionApi, deleteSecretExceptionApi, fetchSecretExceptionsApi } from '@/lib/api'
import { isAdmin } from '@/lib/domain'
import { copyToClipboard } from '@/lib/remediation'
import { useSession } from '@/providers/session'
import type { Project, SecretException, SecretExceptionKind } from '@/types/domain'

const KIND_LABEL: Record<SecretExceptionKind, string> = {
  path: 'File path (glob)',
  rule: 'Scanner rule',
  fingerprint: 'Fingerprint',
}

const KIND_PLACEHOLDER: Record<SecretExceptionKind, string> = {
  path: 'e.g. **/testdata/**',
  rule: 'e.g. generic-api-key',
  fingerprint: '64-character fingerprint from a finding',
}

/**
 * CI setup and exceptions for leaked secrets. `tokens` is the project token
 * manager, shown here when the push section above (which also lists them) is hidden.
 */
export function SecretScanningSection({ project: p, tokens }: { project: Project; tokens?: ReactNode }) {
  const { me } = useSession()
  const [copied, setCopied] = useState(false)
  const onTailnet = window.location.hostname.endsWith('.ts.net')
  const snippet = secretsSnippet(onTailnet)

  return (
    <>
      <SectionTitle id="leaked-secrets">Leaked secrets</SectionTitle>
      <PaddedCard>
        <Note>
          Your CI runs Gitleaks (or TruffleHog) with <Mono>warden-scan</Mono> on every branch and pull request and sends
          Warden only an HMAC fingerprint of each secret, never its value.{' '}
          <Link to={`/secrets?projectId=${p.id}&status=all`} className="text-primary hover:underline">
            View this project&apos;s secrets
          </Link>
        </Note>

        {tokens}

        <div className="mt-4 rounded-md border bg-subtle/40 px-3.5 py-3 text-xs">
          <div className="mb-2 font-semibold text-foreground">GitHub Actions secrets required</div>
          <ul className="m-0 grid list-disc gap-1.5 pl-4 text-muted-foreground">
            <li>
              <Mono className="text-foreground">WARDEN_TOKEN</Mono> — a project token (the same one inventories use).
            </li>
            <li>
              <Mono className="text-foreground">WARDEN_URL</Mono> — <Mono className="text-foreground">{window.location.origin}</Mono>
            </li>
            <li>
              <Mono className="text-foreground">WARDEN_FINGERPRINT_KEY</Mono> — the organization key, shared by every
              repository.{' '}
              {isAdmin(me) ? (
                <>
                  Generate it in{' '}
                  <Link to="/integrations" className="text-primary hover:underline">
                    Integrations
                  </Link>
                  .
                </>
              ) : (
                'Ask an admin for it.'
              )}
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
            <Mono className="text-xs text-muted-foreground">.github/workflows/warden-secrets.yml</Mono>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={async () => {
                await copyToClipboard(snippet)
                setCopied(true)
                toast.success('Workflow copied')
                window.setTimeout(() => setCopied(false), 2000)
              }}
            >
              {copied ? <CheckIcon data-icon="inline-start" /> : <CopyIcon data-icon="inline-start" />}
              {copied ? 'Copied' : 'Copy'}
            </Button>
          </div>
          <pre className="overflow-x-auto px-3.5 py-3 font-mono text-xs leading-normal">{snippet}</pre>
        </div>
        <p className="mt-2 text-xs text-muted-foreground">
          Run it once manually to scan the full history; later runs scan only new commits. Never upload the raw scanner
          report as an artifact: it contains the secret values.
        </p>

        <SecretExceptions projectId={p.id} />
      </PaddedCard>
    </>
  )
}

function SecretExceptions({ projectId }: { projectId: string }) {
  const [exceptions, setExceptions] = useState<SecretException[] | null>(null)
  const [kind, setKind] = useState<SecretExceptionKind>('path')
  const [value, setValue] = useState('')
  const [saving, setSaving] = useState(false)
  const [deletingId, setDeletingId] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      setExceptions(await fetchSecretExceptionsApi(projectId))
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load exceptions')
    }
  }, [projectId])

  useEffect(() => {
    void load()
  }, [load])

  const add = async (e: FormEvent) => {
    e.preventDefault()
    if (!value.trim()) return
    setSaving(true)
    try {
      await createSecretExceptionApi(projectId, { kind, value: value.trim() })
      setValue('')
      await load()
      toast.success('Exception added')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to add exception')
    } finally {
      setSaving(false)
    }
  }

  const remove = async (ex: SecretException) => {
    setDeletingId(ex.id)
    try {
      await deleteSecretExceptionApi(projectId, ex.id)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove exception')
    } finally {
      setDeletingId(null)
    }
  }

  return (
    <div className="mt-5">
      <h3 className="text-[13px] font-semibold">Exceptions</h3>
      <p className="mb-2 text-xs text-muted-foreground">
        Findings that match are ignored on ingestion, such as test fixtures or example keys. They do not close secrets
        already reported. Marking a secret as a false positive can add its fingerprint here.
      </p>

      {exceptions === null ? (
        <p className="py-3 text-center text-[13px] text-muted-foreground">Loading exceptions…</p>
      ) : exceptions.length === 0 ? (
        <p className="rounded-md border border-dashed px-3 py-4 text-center text-[13px] text-muted-foreground">No exceptions.</p>
      ) : (
        <div className="divide-y rounded-md border">
          {exceptions.map((ex) => (
            <div key={ex.id} className="flex flex-wrap items-center gap-x-3 gap-y-2 px-3 py-2.5">
              <div className="min-w-0 flex-1">
                <Mono className="wrap-anywhere">{ex.kind === 'fingerprint' ? `${ex.value.slice(0, 16)}…` : ex.value}</Mono>
                <div className="text-xs text-muted-foreground">
                  {KIND_LABEL[ex.kind]}
                  {ex.createdBy && <> · added by {ex.createdBy}</>}
                  {ex.note && <> · {ex.note}</>}
                </div>
              </div>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => void remove(ex)}
                disabled={deletingId !== null}
              >
                <Trash2Icon className="size-3.5" />
                Remove
              </Button>
            </div>
          ))}
        </div>
      )}

      <form onSubmit={add} className="mt-3 flex flex-wrap gap-2">
        <FilterSelect
          label="Exception type"
          className="w-44 max-md:w-full"
          value={kind}
          onChange={(v) => setKind(v as SecretExceptionKind)}
          options={(Object.keys(KIND_LABEL) as SecretExceptionKind[]).map((k): [string, string] => [k, KIND_LABEL[k]])}
        />
        <Input
          aria-label="Exception value"
          className="min-w-48 flex-1"
          placeholder={KIND_PLACEHOLDER[kind]}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          maxLength={500}
        />
        <Button type="submit" variant="outline" disabled={saving || !value.trim()}>
          {saving && <Spinner data-icon="inline-start" />}
          Add exception
        </Button>
      </form>
    </div>
  )
}

function secretsSnippet(onTailnet: boolean): string {
  const tailscaleStep = onTailnet
    ? `
      - name: Connect to tailnet
        uses: tailscale/github-action@v4
        with:
          oauth-client-id: \${{ secrets.TS_OAUTH_CLIENT_ID }}
          oauth-secret: \${{ secrets.TS_OAUTH_SECRET }}
          tags: tag:warden-ci
`
    : ''
  return `# .github/workflows/warden-secrets.yml
name: Warden secrets

on:
  push:
    branches: ["**"]
  pull_request:
  workflow_dispatch: # run once manually to scan the full history

permissions:
  contents: read

jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
${tailscaleStep}
      - name: Scan for leaked secrets
        env:
          WARDEN_URL: \${{ secrets.WARDEN_URL }}
          WARDEN_TOKEN: \${{ secrets.WARDEN_TOKEN }}
          WARDEN_FINGERPRINT_KEY: \${{ secrets.WARDEN_FINGERPRINT_KEY }}
        # Pin the image to a release version or digest: this step runs next to your CI secrets
        run: |
          docker run --rm -v "$PWD:/repo" -v "$GITHUB_EVENT_PATH:$GITHUB_EVENT_PATH:ro" \\
            -e GITHUB_ACTIONS -e GITHUB_EVENT_NAME -e GITHUB_EVENT_PATH \\
            -e GITHUB_REF_NAME -e GITHUB_HEAD_REF -e GITHUB_SHA \\
            -e WARDEN_URL -e WARDEN_TOKEN -e WARDEN_FINGERPRINT_KEY \\
            ghcr.io/gustmrg/warden-scan:latest`
}
