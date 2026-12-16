import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { useParams } from 'react-router'
import { toast } from 'sonner'
import { ExternalLinkIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import {
  Breadcrumb,
  Empty,
  Field,
  ListCard,
  Mono,
  Note,
  PaddedCard,
  PageHeader,
  Row,
  SectionTitle,
} from '@/components/page'
import { SeverityTag, StatusTag, Tag } from '@/components/tags'
import {
  fetchSecurityFindingDetailApi,
  linkSecurityFindingTicketApi,
  triageSecurityFindingApi,
} from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import { hasRole } from '@/lib/domain'
import { CATEGORY_LABEL, SCAN_SOURCE_LABEL } from '@/lib/security-scans'
import { useSession } from '@/providers/session'
import type { SecurityFinding } from '@/types/domain'

export function SecurityFindingDetailPage() {
  const { id } = useParams()
  const { me, myProjects, notifySecurityScanChange } = useSession()
  const [finding, setFinding] = useState<SecurityFinding | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const [triageMode, setTriageMode] = useState<'accepted' | 'not_applicable' | null>(null)
  const [justification, setJustification] = useState('')
  const [expiresDate, setExpiresDate] = useState(() => {
    const d = new Date()
    d.setDate(d.getDate() + 30)
    return d.toISOString().slice(0, 10)
  })
  const [saving, setSaving] = useState(false)
  const [ticketInput, setTicketInput] = useState('')
  const [savingTicket, setSavingTicket] = useState(false)

  const load = useCallback(async () => {
    if (!id) return
    setError(null)
    try {
      const f = await fetchSecurityFindingDetailApi(id)
      setFinding(f)
      setTicketInput(f.externalIssueUrl ?? '')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load security finding')
    } finally {
      setLoading(false)
    }
  }, [id])

  useEffect(() => {
    void load()
  }, [load])

  if (loading) {
    return (
      <ListCard>
        <Empty>
          <span className="inline-flex items-center gap-2">
            <Spinner className="size-4" />
            Loading security finding...
          </span>
        </Empty>
      </ListCard>
    )
  }

  if (error || !finding) {
    return (
      <>
        <Breadcrumb items={[{ label: 'Security scans', to: '/security-scans' }, { label: 'Finding' }]} />
        <Note tone="warn">{error ?? 'Security finding not found.'}</Note>
      </>
    )
  }

  const project = myProjects.find((p) => p.id === finding.projectId)
  const canMaintain = project ? hasRole(me, project, 'maintainer') : false

  const submitTriage = async (e: FormEvent) => {
    e.preventDefault()
    if (!triageMode) return
    if (justification.trim().length < 5) {
      toast.error('Enter a justification of at least 5 characters.')
      return
    }
    setSaving(true)
    try {
      if (triageMode === 'accepted') {
        await triageSecurityFindingApi(finding.id, {
          status: 'accepted',
          justification: justification.trim(),
          acceptedExpiresAt: new Date(`${expiresDate}T23:59:59Z`).toISOString(),
        })
        toast.success('Risk accepted')
      } else {
        await triageSecurityFindingApi(finding.id, {
          status: 'not_applicable',
          justification: justification.trim(),
        })
        toast.success('Marked as not applicable')
      }
      setTriageMode(null)
      setJustification('')
      notifySecurityScanChange()
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save decision')
    } finally {
      setSaving(false)
    }
  }

  const handleReopen = async () => {
    setSaving(true)
    try {
      await triageSecurityFindingApi(finding.id, { status: 'open', note: 'Reopened from dashboard' })
      toast.success('Finding reopened')
      notifySecurityScanChange()
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to reopen finding')
    } finally {
      setSaving(false)
    }
  }

  const saveTicket = async (e: FormEvent) => {
    e.preventDefault()
    setSavingTicket(true)
    try {
      const trimmed = ticketInput.trim()
      await linkSecurityFindingTicketApi(finding.id, trimmed ? trimmed : null)
      toast.success(trimmed ? 'Ticket linked' : 'Ticket unlinked')
      notifySecurityScanChange()
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update ticket link')
    } finally {
      setSavingTicket(false)
    }
  }

  return (
    <>
      <Breadcrumb
        items={[
          { label: 'Security scans', to: '/security-scans' },
          ...(project ? [{ label: project.name, to: `/projects/${project.id}/security` }] : []),
          { label: finding.ruleId },
        ]}
      />

      <PageHeader
        title={finding.title}
        sub={
          <span className="flex flex-wrap items-center gap-1.5">
            <SeverityTag sev={finding.severity} />
            <StatusTag status={finding.status} />
            <Tag tone="muted">{CATEGORY_LABEL[finding.category]}</Tag>
            <Tag tone="neutral">{SCAN_SOURCE_LABEL[finding.source]}</Tag>
            {finding.cweId && <Tag tone="neutral">{finding.cweId}</Tag>}
            {finding.owaspCategory && <Tag tone="neutral">OWASP {finding.owaspCategory}</Tag>}
          </span>
        }
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="grid gap-4 lg:col-span-2">
          <PaddedCard>
            <h2 className="mb-2 text-sm font-semibold">Details</h2>
            <p className="text-sm leading-relaxed text-foreground">
              {finding.description || 'No additional description provided by the scanner.'}
            </p>
            <dl className="mt-4 grid grid-cols-1 gap-2 border-t pt-3 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-muted-foreground">Rule ID</dt>
                <dd className="mt-0.5 font-medium">
                  <Mono>{finding.ruleId}</Mono>
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Tool</dt>
                <dd className="mt-0.5 font-medium">{finding.toolName}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-muted-foreground">Location</dt>
                <dd className="mt-0.5 font-medium break-all">
                  {finding.method && <Tag tone="muted" className="mr-1.5">{finding.method}</Tag>}
                  <Mono>{finding.location || '—'}</Mono>
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">First seen</dt>
                <dd className="mt-0.5">{formatDateTime(finding.firstSeenAt)}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Last seen</dt>
                <dd className="mt-0.5">{formatDateTime(finding.lastSeenAt)}</dd>
              </div>
            </dl>
          </PaddedCard>

          {finding.evidenceRedacted && (
            <PaddedCard>
              <h2 className="mb-2 text-sm font-semibold">Evidence (redacted)</h2>
              <pre className="overflow-x-auto rounded-md border bg-code p-3 font-mono text-xs leading-relaxed">
                {finding.evidenceRedacted}
              </pre>
            </PaddedCard>
          )}

          {finding.remediation && (
            <PaddedCard>
              <h2 className="mb-2 text-sm font-semibold">Remediation guidance</h2>
              <p className="text-sm leading-relaxed whitespace-pre-wrap text-foreground">{finding.remediation}</p>
            </PaddedCard>
          )}

          <div>
            <SectionTitle className="mt-0">Audit trail</SectionTitle>
            <ListCard>
              {!finding.events || finding.events.length === 0 ? (
                <Empty>No events recorded.</Empty>
              ) : (
                finding.events.map((ev) => (
                  <Row key={ev.id}>
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-medium text-foreground">
                        {ev.note ?? ev.eventType}
                      </div>
                      <div className="mt-0.5 text-[11px] text-muted-foreground">
                        {ev.eventType} · {formatDateTime(ev.createdAt)}
                      </div>
                    </div>
                  </Row>
                ))
              )}
            </ListCard>
          </div>
        </div>

        <div className="grid content-start gap-4">
          <PaddedCard>
            <h2 className="mb-2 text-sm font-semibold">Triage</h2>
            {finding.justification && (
              <Note className="mb-3">
                <b>Decision ({finding.decidedBy ?? 'maintainer'}):</b> {finding.justification}
                {finding.acceptedExpiresAt && (
                  <span className="mt-1 block text-xs">Expires: {formatDateTime(finding.acceptedExpiresAt)}</span>
                )}
              </Note>
            )}
            {!canMaintain ? (
              <p className="text-xs text-muted-foreground">Maintainer permissions are required to triage findings.</p>
            ) : (
              <div className="grid gap-2">
                {finding.status === 'open' ? (
                  <>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        type="button"
                        variant={triageMode === 'accepted' ? 'default' : 'outline'}
                        size="sm"
                        onClick={() => setTriageMode(triageMode === 'accepted' ? null : 'accepted')}
                      >
                        Accept risk
                      </Button>
                      <Button
                        type="button"
                        variant={triageMode === 'not_applicable' ? 'default' : 'outline'}
                        size="sm"
                        onClick={() => setTriageMode(triageMode === 'not_applicable' ? null : 'not_applicable')}
                      >
                        Not applicable
                      </Button>
                    </div>
                    {triageMode && (
                      <form onSubmit={submitTriage} className="mt-2 grid gap-2.5 border-t pt-3">
                        <Field label="Justification" htmlFor="sec-triage-why">
                          <Input
                            id="sec-triage-why"
                            value={justification}
                            onChange={(e) => setJustification(e.target.value)}
                            placeholder="Explain why this risk is accepted or not applicable..."
                            required
                          />
                        </Field>
                        {triageMode === 'accepted' && (
                          <Field label="Expiration date" htmlFor="sec-triage-exp">
                            <Input
                              id="sec-triage-exp"
                              type="date"
                              value={expiresDate}
                              onChange={(e) => setExpiresDate(e.target.value)}
                              required
                            />
                          </Field>
                        )}
                        <div className="flex gap-2">
                          <Button type="submit" size="sm" disabled={saving}>
                            {saving && <Spinner data-icon="inline-start" />}
                            Confirm
                          </Button>
                          <Button type="button" variant="outline" size="sm" onClick={() => setTriageMode(null)}>
                            Cancel
                          </Button>
                        </div>
                      </form>
                    )}
                  </>
                ) : (
                  <Button type="button" variant="outline" size="sm" disabled={saving} onClick={() => void handleReopen()}>
                    {saving && <Spinner data-icon="inline-start" />}
                    Reopen finding
                  </Button>
                )}
              </div>
            )}
          </PaddedCard>

          <PaddedCard>
            <h2 className="mb-2 text-sm font-semibold">External ticket</h2>
            {finding.externalIssueUrl && (
              <a
                href={finding.externalIssueUrl}
                target="_blank"
                rel="noreferrer"
                className="mb-2 inline-flex items-center gap-1 text-xs text-primary hover:underline break-all"
              >
                {finding.externalIssueUrl}
                <ExternalLinkIcon className="size-3 shrink-0" />
              </a>
            )}
            {canMaintain && (
              <form onSubmit={saveTicket} className="grid gap-2">
                <Input
                  type="url"
                  value={ticketInput}
                  onChange={(e) => setTicketInput(e.target.value)}
                  placeholder="https://linear.app/... or GitHub issue URL"
                />
                <Button type="submit" variant="outline" size="sm" disabled={savingTicket}>
                  {savingTicket && <Spinner data-icon="inline-start" />}
                  {ticketInput.trim() ? 'Save ticket link' : 'Unlink ticket'}
                </Button>
              </form>
            )}
          </PaddedCard>
        </div>
      </div>
    </>
  )
}
