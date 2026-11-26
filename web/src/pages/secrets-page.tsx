import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router'
import { z } from 'zod'
import { toast } from 'sonner'
import { ShieldCheckIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import {
  DetailItem,
  DetailList,
  Empty,
  EmptyState,
  Field,
  ListCard,
  Mono,
  Muted,
  Note,
  PageHeader,
  Row,
  RowSide,
  RowTitle,
  SectionTitle,
} from '@/components/page'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Segmented } from '@/components/segmented'
import { Tag, type TagTone } from '@/components/tags'
import { fetchSecretFindingApi, fetchSecretFindingsApi, triageSecretApi } from '@/lib/api'
import { formatDateTime, relativeDay } from '@/lib/dates'
import { hasRole } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { RelatedSecret, SecretFinding, SecretFindingEvent, SecretStatus } from '@/types/domain'

const STATUS_FILTERS: [SecretStatus | 'all', string][] = [
  ['open', 'Open'],
  ['rotated', 'Rotated'],
  ['false_positive', 'False positive'],
  ['all', 'All'],
]

const SECRET_STATUS_LABEL: Record<SecretStatus, string> = {
  open: 'Open',
  rotated: 'Rotated',
  false_positive: 'False positive',
}

const SECRET_STATUS_TONE: Record<SecretStatus, TagTone> = {
  open: 'neutral',
  rotated: 'ok',
  false_positive: 'muted',
}

const justification = z.string().trim().min(5, 'Justification must be at least 5 characters.')

function readStatus(raw: string | null): SecretStatus | 'all' {
  return STATUS_FILTERS.find(([v]) => v === raw)?.[0] ?? 'open'
}

const shortSha = (sha: string) => sha.slice(0, 7)
const location = (s: SecretFinding) => (s.line ? `${s.file}:${s.line}` : s.file)

export function SecretsPage() {
  const { myProjects, liveTick } = useSession()
  const [params, setParams] = useSearchParams()
  const status = readStatus(params.get('status'))
  const projectId = params.get('projectId') ?? ALL
  const selectedId = params.get('id')
  const [secrets, setSecrets] = useState<SecretFinding[] | null>(null)
  const [error, setError] = useState<string | null>(null)

  const setParam = (key: string, value: string | null) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (value === null) next.delete(key)
        else next.set(key, value)
        return next
      },
      { replace: key !== 'id' },
    )

  const load = useCallback(async () => {
    try {
      const res = await fetchSecretFindingsApi({ status, projectId: projectId === ALL ? undefined : projectId })
      setSecrets(res.secrets)
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load leaked secrets')
    }
  }, [status, projectId])

  useEffect(() => {
    void load()
  }, [load, liveTick])

  const projectOptions: [string, string][] = [
    [ALL, 'All projects'],
    ...[...myProjects].sort((a, b) => a.name.localeCompare(b.name)).map((p): [string, string] => [p.id, p.name]),
  ]
  const filtered = status !== 'open' || projectId !== ALL

  return (
    <>
      <PageHeader
        title="Leaked secrets"
        sub="API keys, passwords and credentials committed to repositories, live credentials first."
        actions={
          <Segmented
            value={status}
            onChange={(v) => setParam('status', v === 'open' ? null : v)}
            options={STATUS_FILTERS}
          />
        }
      />
      <Note>
        Scanners run in your CI and send only an HMAC fingerprint of each secret: the value never reaches Warden. Fix a leak
        by rotating the credential at its provider. Deleting the commit is not enough, because the value stays in Git
        history and in every clone.
      </Note>

      <div className="mb-3 flex flex-wrap gap-2">
        <FilterSelect
          label="Project"
          className="w-60 max-md:w-full"
          value={projectId}
          onChange={(v) => setParam('projectId', v === ALL ? null : v)}
          options={projectOptions}
        />
      </div>

      {error && (
        <Note tone="warn">
          {error}{' '}
          <button type="button" className="font-medium text-primary hover:underline" onClick={() => void load()}>
            Try again
          </button>
        </Note>
      )}

      <ListCard>
        {secrets === null ? (
          <Empty>{error ? 'Leaked secrets are unavailable.' : 'Loading leaked secrets…'}</Empty>
        ) : secrets.length ? (
          secrets.map((s) => (
            <SecretRow key={s.id} secret={s} onOpen={() => setParam('id', s.id)} />
          ))
        ) : filtered ? (
          <Empty>No leaked secrets match these filters.</Empty>
        ) : (
          <EmptyState icon={<ShieldCheckIcon />} title="No open leaked secrets">
            Secrets appear here once a project&apos;s CI runs <Mono>warden-scan</Mono>. Set it up under{' '}
            <b>Project → Settings → Leaked secrets</b>.
          </EmptyState>
        )}
      </ListCard>

      <SecretDialog id={selectedId} onClose={() => setParam('id', null)} onChanged={load} />
    </>
  )
}

function VerificationTag({ verified }: { verified: boolean | null }) {
  if (verified === true) {
    return (
      <Tag tone="critical" title="The scanner confirmed with the provider that this credential works">
        Live
      </Tag>
    )
  }
  if (verified === false) return <Tag tone="muted">Inactive</Tag>
  return (
    <Tag tone="warn" title="Not verified with the provider: treat it as live until rotated">
      Unverified
    </Tag>
  )
}

function SecretRow({ secret: s, onOpen }: { secret: SecretFinding; onOpen: () => void }) {
  return (
    <button
      type="button"
      onClick={onOpen}
      className="block w-full text-left transition-colors hover:bg-hover focus-visible:bg-hover focus-visible:outline-none"
    >
      <Row>
        <div className="w-24 shrink-0">
          <VerificationTag verified={s.verified} />
        </div>
        <div className="min-w-0 flex-1">
          <RowTitle>{s.ruleId}</RowTitle>
          <Muted>
            <Mono>{location(s)}</Mono>
          </Muted>
          <Muted>
            {s.branch && <>{s.branch} · </>}commit <Mono className="text-xs">{shortSha(s.commit)}</Mono>
          </Muted>
        </div>
        <RowSide>
          <div className="font-medium text-foreground">{s.projectName}</div>
          <div>First seen {relativeDay(s.firstSeenAt)}</div>
          {s.status !== 'open' && <Tag tone={SECRET_STATUS_TONE[s.status]}>{SECRET_STATUS_LABEL[s.status]}</Tag>}
        </RowSide>
      </Row>
    </button>
  )
}

interface SecretDetail {
  secret: SecretFinding
  events: SecretFindingEvent[]
  related: RelatedSecret[]
}

function SecretDialog({ id, onClose, onChanged }: { id: string | null; onClose: () => void; onChanged: () => Promise<void> }) {
  return (
    <Dialog open={id !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        {id && <SecretDetailView key={id} id={id} onChanged={onChanged} />}
      </DialogContent>
    </Dialog>
  )
}

function SecretDetailView({ id, onChanged }: { id: string; onChanged: () => Promise<void> }) {
  const { me, myProjects, liveTick } = useSession()
  const [detail, setDetail] = useState<SecretDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [decision, setDecision] = useState<'rotated' | 'false_positive' | null>(null)

  const load = useCallback(async () => {
    try {
      setDetail(await fetchSecretFindingApi(id))
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load secret')
    }
  }, [id])

  useEffect(() => {
    void load()
  }, [load, liveTick])

  if (!detail) {
    return (
      <>
        <DialogHeader>
          <DialogTitle>Leaked secret</DialogTitle>
          <DialogDescription className="sr-only">Details of a leaked secret</DialogDescription>
        </DialogHeader>
        <div className="py-6 text-center text-muted-foreground">{error ?? <Spinner className="mx-auto size-5" />}</div>
      </>
    )
  }

  const { secret: s, events, related } = detail
  const project = myProjects.find((p) => p.id === s.projectId)
  const canTriage = !!project && hasRole(me, project, 'maintainer')

  const afterChange = async () => {
    setDecision(null)
    await Promise.all([load(), onChanged()])
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle className="flex flex-wrap items-center gap-2 pr-6">
          {s.ruleId}
          <VerificationTag verified={s.verified} />
          <Tag tone={SECRET_STATUS_TONE[s.status]}>{SECRET_STATUS_LABEL[s.status]}</Tag>
        </DialogTitle>
        <DialogDescription className="text-[12.5px]">
          {s.description ?? 'Credential detected by a secret scanner in CI.'}
        </DialogDescription>
      </DialogHeader>

      <DetailList>
        <DetailItem label="Project">
          <Link to={`/projects/${s.projectId}`} className="text-primary hover:underline">
            {s.projectName}
          </Link>
        </DetailItem>
        <DetailItem label="Location">
          <Mono>{location(s)}</Mono>
        </DetailItem>
        <DetailItem label="Commit">
          <Mono>{s.commit}</Mono>
          {s.branch && <> on {s.branch}</>}
        </DetailItem>
        <DetailItem label="Scanner">{s.scanner === 'gitleaks' ? 'Gitleaks' : 'TruffleHog'}</DetailItem>
        <DetailItem label="First seen">{formatDateTime(s.firstSeenAt)}</DetailItem>
        <DetailItem label="Last seen">{formatDateTime(s.lastSeenAt)}</DetailItem>
        <DetailItem label="Fingerprint">
          <Mono className="text-xs text-muted-foreground" title={s.fingerprint}>
            {s.fingerprint.slice(0, 16)}… (key v{s.keyVersion})
          </Mono>
        </DetailItem>
        {s.status !== 'open' && (
          <DetailItem label="Decision">
            {SECRET_STATUS_LABEL[s.status]}
            {s.decidedBy && <> by {s.decidedBy}</>}
            {s.decidedAt && <> on {formatDateTime(s.decidedAt)}</>}
            {s.justification && <div className="mt-1 text-muted-foreground">{s.justification}</div>}
          </DetailItem>
        )}
      </DetailList>

      {related.length > 0 && (
        <div>
          <SectionTitle className="mt-1">Same credential in other projects</SectionTitle>
          <ul className="m-0 grid gap-1 pl-4 text-[13px] list-disc">
            {related.map((r) => (
              <li key={r.id}>
                <Link to={`/secrets?status=all&id=${r.id}`} className="text-primary hover:underline">
                  {r.projectName}
                </Link>{' '}
                <span className="text-muted-foreground">· {SECRET_STATUS_LABEL[r.status]}</span>
              </li>
            ))}
          </ul>
          <p className="mt-1 text-xs text-muted-foreground">Marking it as rotated also closes it in these projects.</p>
        </div>
      )}

      {canTriage &&
        (decision ? (
          <TriageForm secret={s} status={decision} onCancel={() => setDecision(null)} onDone={afterChange} />
        ) : s.status === 'open' ? (
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => setDecision('rotated')}>Mark as rotated</Button>
            <Button variant="outline" onClick={() => setDecision('false_positive')}>
              False positive
            </Button>
          </div>
        ) : (
          <ReopenButton secret={s} onDone={afterChange} />
        ))}

      <div>
        <SectionTitle className="mt-1">Audit trail</SectionTitle>
        <ol className="m-0 grid gap-2 p-0 text-[13px]">
          {events.map((ev) => (
            <li key={ev.id} className="list-none">
              <span className="text-xs text-muted-foreground">{formatDateTime(ev.createdAt)}</span>
              <div>{ev.note ?? eventLabel(ev)}</div>
            </li>
          ))}
        </ol>
      </div>
    </>
  )
}

function eventLabel(ev: SecretFindingEvent): string {
  if (ev.eventType === 'detected') return 'Detected'
  if (ev.toStatus) return `Status changed to ${SECRET_STATUS_LABEL[ev.toStatus].toLowerCase()}`
  return ev.eventType
}

function TriageForm({
  secret,
  status,
  onCancel,
  onDone,
}: {
  secret: SecretFinding
  status: 'rotated' | 'false_positive'
  onCancel: () => void
  onDone: () => Promise<void>
}) {
  const [note, setNote] = useState('')
  const [addException, setAddException] = useState(true)
  const [noteError, setNoteError] = useState<string>()
  const [saving, setSaving] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const result = justification.safeParse(note)
    if (!result.success) {
      setNoteError(result.error.issues[0]?.message)
      return
    }
    setSaving(true)
    try {
      const res = await triageSecretApi(secret.id, {
        status,
        note: result.data,
        ...(status === 'false_positive' ? { addException } : {}),
      })
      toast.success(
        status === 'rotated'
          ? res.alsoRotated
            ? `Marked as rotated here and in ${res.alsoRotated} other ${res.alsoRotated === 1 ? 'project' : 'projects'}`
            : 'Marked as rotated'
          : 'Marked as a false positive',
      )
      await onDone()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update secret')
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={submit} noValidate className="rounded-md border px-3.5 py-3">
      <Field
        label={status === 'rotated' ? 'How was the credential rotated? (required)' : 'Why is this not a real secret? (required)'}
        htmlFor="secret-note"
      >
        <Textarea
          id="secret-note"
          autoFocus
          placeholder={
            status === 'rotated' ? 'e.g. Key revoked in AWS IAM and replaced in the vault' : 'e.g. Example key from the docs'
          }
          value={note}
          onChange={(e) => setNote(e.target.value)}
          aria-invalid={!!noteError}
          className="min-h-19"
        />
        {noteError && <p className="mt-1.25 text-[11.5px] text-danger-text">{noteError}</p>}
      </Field>
      {status === 'false_positive' && (
        <label className="mb-3.5 flex cursor-pointer items-start gap-2 text-[13px]">
          <Checkbox className="mt-0.5" checked={addException} onCheckedChange={(v) => setAddException(v === true)} />
          Ignore this value in future scans of this project
        </label>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={saving}>
          {saving && <Spinner data-icon="inline-start" />}
          {saving ? 'Saving…' : 'Confirm'}
        </Button>
        <Button type="button" variant="outline" disabled={saving} onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  )
}

function ReopenButton({ secret, onDone }: { secret: SecretFinding; onDone: () => Promise<void> }) {
  const [saving, setSaving] = useState(false)
  const reopen = async () => {
    setSaving(true)
    try {
      await triageSecretApi(secret.id, { status: 'open' })
      toast.success('Secret reopened')
      await onDone()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to reopen secret')
    } finally {
      setSaving(false)
    }
  }
  return (
    <div>
      <Button variant="outline" onClick={() => void reopen()} disabled={saving}>
        {saving && <Spinner data-icon="inline-start" />}
        Reopen
      </Button>
    </div>
  )
}
