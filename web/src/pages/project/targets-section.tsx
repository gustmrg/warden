import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { CheckCircle2Icon, CopyIcon, PlayIcon, PlusIcon, ShieldCheckIcon, Trash2Icon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Field, Mono, Note, PaddedCard, SectionTitle } from '@/components/page'
import { FilterSelect } from '@/components/filter-select'
import { Tag } from '@/components/tags'
import {
  createProjectTargetApi,
  deleteProjectTargetApi,
  fetchProjectTargetsApi,
  scanProjectTargetApi,
  updateProjectTargetApi,
  verifyProjectTargetApi,
} from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import { copyToClipboard } from '@/lib/remediation'
import { ENVIRONMENT_LABEL, SCAN_PROFILE_LABEL, extractTargetHost } from '@/lib/security-scans'
import { useSession } from '@/providers/session'
import type { Project, ProjectTarget, TargetEnvironment, TargetScanProfile } from '@/types/domain'

export function ProjectTargetsSection({ project }: { project: Project }) {
  const { securityScanTick, notifySecurityScanChange } = useSession()
  const [targets, setTargets] = useState<ProjectTarget[]>([])
  const [loading, setLoading] = useState(true)
  const [adding, setAdding] = useState(false)
  const [saving, setSaving] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [verifyOpenId, setVerifyOpenId] = useState<string | null>(null)

  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [environment, setEnvironment] = useState<TargetEnvironment>('staging')
  const [scanProfile, setScanProfile] = useState<TargetScanProfile>('http_tls')
  const [scheduleEnabled, setScheduleEnabled] = useState(false)
  const [openapiUrl, setOpenapiUrl] = useState('')
  const [authHeaderName, setAuthHeaderName] = useState('')
  const [authHeaderValue, setAuthHeaderValue] = useState('')

  const load = useCallback(async () => {
    try {
      const list = await fetchProjectTargetsApi(project.id)
      setTargets(list)
    } catch {
      // keep previous targets on transient errors
    } finally {
      setLoading(false)
    }
  }, [project.id])

  useEffect(() => {
    void load()
  }, [load, securityScanTick])

  const resetForm = () => {
    setName('')
    setUrl('')
    setEnvironment('staging')
    setScanProfile('http_tls')
    setScheduleEnabled(false)
    setOpenapiUrl('')
    setAuthHeaderName('')
    setAuthHeaderValue('')
  }

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim() || !url.trim()) {
      toast.error('Target name and URL are required.')
      return
    }
    setSaving(true)
    try {
      await createProjectTargetApi(project.id, {
        name: name.trim(),
        url: url.trim(),
        environment,
        scanProfile,
        enabled: true,
        scheduleEnabled,
        openapiUrl: openapiUrl.trim() || null,
        authConfig:
          authHeaderName.trim() || authHeaderValue.trim()
            ? { headerName: authHeaderName.trim(), headerValue: authHeaderValue.trim() }
            : null,
      })
      toast.success('Security target added')
      resetForm()
      setAdding(false)
      notifySecurityScanChange()
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to add target')
    } finally {
      setSaving(false)
    }
  }

  const handleToggle = async (target: ProjectTarget, patch: { enabled?: boolean; scheduleEnabled?: boolean }) => {
    setBusyId(target.id)
    try {
      await updateProjectTargetApi(project.id, target.id, patch)
      notifySecurityScanChange()
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update target')
    } finally {
      setBusyId(null)
    }
  }

  const handleDelete = async (target: ProjectTarget) => {
    setBusyId(target.id)
    try {
      await deleteProjectTargetApi(project.id, target.id)
      toast.success(`Target "${target.name}" removed`)
      notifySecurityScanChange()
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove target')
    } finally {
      setBusyId(null)
    }
  }

  const handleVerify = async (target: ProjectTarget, method: 'dns_txt' | 'well_known') => {
    setBusyId(target.id)
    try {
      await verifyProjectTargetApi(project.id, target.id, method)
      toast.success(`Domain ownership verified for ${target.name}`)
      setVerifyOpenId(null)
      notifySecurityScanChange()
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Verification failed')
    } finally {
      setBusyId(null)
    }
  }

  const handleScan = async (target: ProjectTarget, profile?: TargetScanProfile) => {
    setBusyId(target.id)
    try {
      const res = await scanProjectTargetApi(project.id, target.id, profile)
      const activeProfile = profile ?? target.scanProfile
      if (res.scan.status === 'queued') {
        toast.success(`Queued ${SCAN_PROFILE_LABEL[activeProfile]} scan for ${target.name}`)
      } else {
        toast.success(
          `Scan completed for ${target.name}: ${res.scan.findingsTotal ?? 0} finding(s) (${res.scan.findingsNew ?? 0} new)`,
        )
      }
      notifySecurityScanChange()
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to run scan')
    } finally {
      setBusyId(null)
    }
  }

  return (
    <>
      <div className="mt-5.5 mb-2 flex flex-wrap items-center justify-between gap-2">
        <SectionTitle className="m-0">Security targets (optional)</SectionTitle>
        {!adding && (
          <Button type="button" variant="outline" size="sm" onClick={() => setAdding(true)}>
            <PlusIcon data-icon="inline-start" />
            Add target
          </Button>
        )}
      </div>
      <PaddedCard>
        <Note>
          Optional. Projects without targets continue monitoring dependencies only. Add an HTTP or API URL here to run
          passive HTTP/TLS posture audits or worker-based OWASP ZAP scans.
        </Note>

        {adding && (
          <form onSubmit={handleCreate} className="mt-4 grid gap-3.5 rounded-md border bg-subtle/30 p-4">
            <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
              <Field label="Target name" htmlFor="target-name">
                <Input
                  id="target-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Staging API"
                  required
                />
              </Field>
              <Field label="Target URL" htmlFor="target-url">
                <Input
                  id="target-url"
                  type="url"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://staging.example.com"
                  required
                />
              </Field>
            </div>

            <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
              <Field label="Environment">
                <FilterSelect
                  label="Environment"
                  value={environment}
                  onChange={(v) => setEnvironment(v as TargetEnvironment)}
                  options={[
                    ['staging', 'Staging'],
                    ['production', 'Production'],
                  ]}
                  className="w-full"
                />
              </Field>
              <Field label="Default scan profile">
                <FilterSelect
                  label="Default scan profile"
                  value={scanProfile}
                  onChange={(v) => setScanProfile(v as TargetScanProfile)}
                  options={[
                    ['http_tls', 'Passive HTTP/TLS (safe for production)'],
                    ['zap_baseline', 'OWASP ZAP Baseline (passive, worker)'],
                    ['zap_api', 'OWASP ZAP API (OpenAPI, verified staging)'],
                  ]}
                  className="w-full"
                />
              </Field>
            </div>

            <Field label="OpenAPI spec URL (optional)" htmlFor="target-openapi">
              <Input
                id="target-openapi"
                type="url"
                value={openapiUrl}
                onChange={(e) => setOpenapiUrl(e.target.value)}
                placeholder="https://staging.example.com/openapi.json"
              />
              <p className="mt-1 text-[11px] text-muted-foreground">
                Used by OWASP ZAP API scans to discover endpoints.
              </p>
            </Field>

            <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
              <Field label="Test auth header name (optional)" htmlFor="target-auth-name">
                <Input
                  id="target-auth-name"
                  value={authHeaderName}
                  onChange={(e) => setAuthHeaderName(e.target.value)}
                  placeholder="Authorization"
                />
                <p className="mt-1 text-[11px] text-muted-foreground">
                  Encrypted at rest with ENCRYPTION_KEY; never shown again.
                </p>
              </Field>
              <Field label="Test auth header value (optional)" htmlFor="target-auth-value">
                <Input
                  id="target-auth-value"
                  type="password"
                  value={authHeaderValue}
                  onChange={(e) => setAuthHeaderValue(e.target.value)}
                  placeholder="Bearer test-account-token"
                />
              </Field>
            </div>

            <label className="flex items-center gap-2 text-xs text-foreground">
              <Checkbox checked={scheduleEnabled} onCheckedChange={(v) => setScheduleEnabled(Boolean(v))} />
              Run passive HTTP/TLS checks on the scheduled scan cycle
            </label>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <Button type="submit" size="sm" disabled={saving}>
                {saving && <Spinner data-icon="inline-start" />}
                Save target
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={saving}
                onClick={() => {
                  resetForm()
                  setAdding(false)
                }}
              >
                Cancel
              </Button>
            </div>
          </form>
        )}

        {loading ? (
          <div className="mt-4 flex items-center gap-2 text-xs text-muted-foreground">
            <Spinner className="size-3.5" />
            Loading targets...
          </div>
        ) : targets.length === 0 ? (
          <p className="mt-4 text-xs text-muted-foreground">
            No security targets configured. This project currently runs dependency monitoring only.
          </p>
        ) : (
          <div className="mt-4 grid gap-3">
            {targets.map((t) => {
              const busy = busyId === t.id
              const host = extractTargetHost(t.url)
              const showVerify = verifyOpenId === t.id
              return (
                <div key={t.id} className="rounded-md border p-3.5">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-foreground">{t.name}</span>
                        <Tag tone={t.environment === 'production' ? 'warn' : 'info'}>
                          {ENVIRONMENT_LABEL[t.environment]}
                        </Tag>
                        <Tag tone="neutral">{SCAN_PROFILE_LABEL[t.scanProfile]}</Tag>
                        {t.verifiedAt ? (
                          <Tag tone="ok">
                            <CheckCircle2Icon className="size-3" />
                            Verified
                          </Tag>
                        ) : (
                          <Tag tone="muted">Unverified</Tag>
                        )}
                        {!t.enabled && <Tag tone="muted">Disabled</Tag>}
                      </div>
                      <div className="mt-1 text-xs text-muted-foreground">
                        <Mono className="break-all text-foreground">{t.url}</Mono>
                        {t.openapiUrl && (
                          <span className="ml-2">
                            · OpenAPI: <Mono className="break-all">{t.openapiUrl}</Mono>
                          </span>
                        )}
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
                        <span>Last scan: {t.lastScannedAt ? formatDateTime(t.lastScannedAt) : 'never'}</span>
                        {t.authConfigHint && <span>· {t.authConfigHint}</span>}
                        <label className="inline-flex items-center gap-1.5 text-foreground">
                          <Checkbox
                            checked={t.scheduleEnabled}
                            disabled={busy}
                            onCheckedChange={(v) => void handleToggle(t, { scheduleEnabled: Boolean(v) })}
                          />
                          Scheduled
                        </label>
                        <label className="inline-flex items-center gap-1.5 text-foreground">
                          <Checkbox
                            checked={t.enabled}
                            disabled={busy}
                            onCheckedChange={(v) => void handleToggle(t, { enabled: Boolean(v) })}
                          />
                          Enabled
                        </label>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={busy || !t.enabled}
                        onClick={() => void handleScan(t, 'http_tls')}
                        title="Run passive HTTP/TLS posture check now"
                      >
                        {busy ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
                        HTTP/TLS
                      </Button>
                      {t.scanProfile !== 'http_tls' && (
                        <Button
                          type="button"
                          size="sm"
                          disabled={busy || !t.enabled}
                          onClick={() => void handleScan(t, t.scanProfile)}
                        >
                          {busy ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
                          {SCAN_PROFILE_LABEL[t.scanProfile]}
                        </Button>
                      )}
                      {!t.verifiedAt && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={busy}
                          onClick={() => setVerifyOpenId(showVerify ? null : t.id)}
                        >
                          <ShieldCheckIcon data-icon="inline-start" />
                          Verify
                        </Button>
                      )}
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        disabled={busy}
                        onClick={() => void handleDelete(t)}
                        aria-label={`Remove ${t.name}`}
                      >
                        <Trash2Icon className="size-3.5 text-muted-foreground" />
                      </Button>
                    </div>
                  </div>

                  {showVerify && !t.verifiedAt && (
                    <div className="mt-3 rounded-md border bg-subtle/40 p-3 text-xs">
                      <div className="font-semibold text-foreground">Prove ownership of {host}</div>
                      <p className="mt-1 text-muted-foreground">
                        Add either a DNS TXT record on <Mono>_warden-verify.{host}</Mono> or a file at{' '}
                        <Mono>/.well-known/warden-verify.txt</Mono> containing:
                      </p>
                      <div className="mt-2 flex flex-wrap items-center gap-2">
                        <Mono className="rounded border bg-background px-2 py-1 text-foreground select-all">
                          {t.verificationRecord}
                        </Mono>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-7 px-2 text-[11px]"
                          onClick={async () => {
                            await copyToClipboard(t.verificationRecord)
                            toast.success('Verification record copied')
                          }}
                        >
                          <CopyIcon data-icon="inline-start" />
                          Copy
                        </Button>
                      </div>
                      <div className="mt-2.5 flex flex-wrap items-center gap-2">
                        <Button type="button" size="sm" disabled={busy} onClick={() => void handleVerify(t, 'dns_txt')}>
                          Verify DNS TXT
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={busy}
                          onClick={() => void handleVerify(t, 'well_known')}
                        >
                          Verify .well-known file
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </PaddedCard>
    </>
  )
}
