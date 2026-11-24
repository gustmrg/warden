import { useState } from 'react'
import { Link, Navigate, useLocation, useParams } from 'react-router'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { FindingRow } from '@/components/finding-row'
import {
  Breadcrumb,
  Chips,
  DetailItem,
  DetailList,
  LinkButton,
  ListCard,
  Mono,
  Note,
  PaddedCard,
  PageHeader,
  SectionTitle,
  type BreadcrumbItem,
} from '@/components/page'
import { Markdown } from '@/components/markdown'
import { KevTag, SeverityTag, SlaTag, StatusTag, Tag } from '@/components/tags'
import { DecisionForm } from '@/pages/finding/decision-form'
import { daysUntil, formatDate } from '@/lib/dates'
import { STATUS_LABEL, getAdvisory, getGroup, getProject, getUser, hasRole, slaInfo } from '@/lib/domain'
import { cn } from '@/lib/utils'
import { simulateAction } from '@/lib/simulate'
import { useSession } from '@/providers/session'
import type { Finding, Project } from '@/types/domain'

export function FindingPage() {
  const { id } = useParams()
  const location = useLocation()
  const { me, myFindings, loading, reopen } = useSession()
  const [deciding, setDeciding] = useState<'accepted' | 'na' | null>(null)

  if (loading) return null

  const f = myFindings.find((x) => x.id === id)
  if (!f) return <Navigate to="/vulnerabilities" replace />

  const a = getAdvisory(f.adv)
  const p = getProject(f.project)
  const isMaintainer = hasRole(me, p, 'maintainer')
  const editable = isMaintainer && f.status === 'open'
  const others = myFindings.filter((x) => x.adv === f.adv && x.id !== f.id)
  const stateFrom = (location.state as { from?: BreadcrumbItem[] } | null)?.from
  const fromItems: BreadcrumbItem[] = stateFrom?.length ? stateFrom : [{ label: 'Vulnerabilities', to: '/vulnerabilities' }]

  return (
    <>
      <Breadcrumb items={[...fromItems, { label: f.adv }]} />
      <PageHeader
        title={a.title}
        actions={
          editable &&
          !deciding && (
            <>
              <Button variant="outline" size="lg" onClick={() => setDeciding('accepted')}>
                Accept risk
              </Button>
              <Button variant="outline" size="lg" onClick={() => setDeciding('na')}>
                Not applicable
              </Button>
            </>
          )
        }
      >
        <Chips className="mt-2 mb-4">
          <SeverityTag sev={a.sev} />
          <KevTag advisory={a} />
          <SlaTag finding={f} />
          {f.dev ? <Tag tone="muted">devDependency</Tag> : <Tag>Production</Tag>}
          <StatusTag status={f.status} />
        </Chips>
      </PageHeader>

      <PaddedCard>
        <FindingDetails finding={f} project={p} />
      </PaddedCard>

      {deciding ? (
        <DecisionForm key={deciding} finding={f} status={deciding} onDone={() => setDeciding(null)} />
      ) : (
        <DecisionSummary finding={f} project={p} canReopen={isMaintainer} onReopen={() => reopen(f.id)} />
      )}

      <SectionTitle>Audit trail</SectionTitle>
      <PaddedCard>
        <div className="flex flex-col gap-2.5">
          {f.events.map((ev, i) => (
            <div key={i} className="flex items-start gap-2.5 text-[13px]">
              <span className={cn('mt-1.5 size-2 shrink-0 rounded-full', i === 0 ? 'bg-border-strong' : 'bg-primary')} />
              <div>
                <b>{formatDate(ev.date)}</b> — {ev.text}
              </div>
            </div>
          ))}
        </div>
      </PaddedCard>

      {others.length > 0 && (
        <>
          <SectionTitle>Other projects affected by this advisory</SectionTitle>
          <ListCard>
            {others.map((x) => (
              <FindingRow key={x.id} finding={x} showProject showOpenStatus from={fromItems} />
            ))}
          </ListCard>
        </>
      )}
    </>
  )
}

function FindingDetails({ finding: f, project: p }: { finding: Finding; project: Project }) {
  const a = getAdvisory(f.adv)
  const sla = slaInfo(f)
  return (
    <DetailList>
      <DetailItem label="Package">
        <Mono>{f.pkg}</Mono>
      </DetailItem>
      <DetailItem label="Installed version">
        <Mono>{f.ver}</Mono>
      </DetailItem>
      <DetailItem label="Fixed version">
        <Mono className="font-bold">{f.fix}</Mono>
      </DetailItem>
      <DetailItem label="Dependency">
        {f.direct ? (
          'Direct'
        ) : (
          <>
            Transitive — introduced by <Mono>{f.via}</Mono>
          </>
        )}
      </DetailItem>
      <DetailItem label="Manifest">
        <Mono>{f.manifest}</Mono>
      </DetailItem>
      <DetailItem label="Project">
        <Link to={`/projects/${p.id}`} className="text-primary hover:underline">
          {p.name}
        </Link>{' '}
        · {getGroup(p.group).name}
      </DetailItem>
      <DetailItem label="SLA due date">
        {sla ? (
          <>
            {formatDate(sla.due)} ({sla.days} days from detection
            {sla.overdue ? (
              <>
                {' — '}
                <span className="font-semibold text-danger-text">overdue by {Math.abs(sla.left)} days</span>
              </>
            ) : (
              ` — ${sla.left} days remaining`
            )}
            )
          </>
        ) : (
          'No mandatory SLA (low / dev)'
        )}
      </DetailItem>
      <DetailItem label="External ticket">
        {f.ticket ? (
          <>
            <Mono>{f.ticket}</Mono> · <LinkButton onClick={simulateAction}>Open in issue tracker</LinkButton>
          </>
        ) : (
          <LinkButton onClick={simulateAction}>Link ticket (Jira / GitHub / GitLab)</LinkButton>
        )}
      </DetailItem>
      <DetailItem label="Evidence">
        Present in inventory for commit <Mono>{p.commit}</Mono>, received on {formatDate(p.inventory)}
      </DetailItem>
      <DetailItem label="Canonical advisory">
        {a.sourceUrl ? (
          <a href={a.sourceUrl} target="_blank" rel="noreferrer" className="text-primary hover:underline">
            {f.adv}
          </a>
        ) : (
          f.adv
        )}
        {a.aliases.length > 0 && <span className="text-[12.5px] text-muted-foreground"> (aliases: {a.aliases.join(', ')})</span>} · published on{' '}
        {formatDate(a.published)} · source OSV.dev
      </DetailItem>
      <DetailItem label="CVSS / EPSS / KEV">
        CVSS {a.cvss ? a.cvss.toFixed(1) : 'N/A'} · EPSS {(a.epss * 100).toFixed(1)}% (30d) · {a.kev ? <b>In CISA KEV</b> : 'Not in KEV'}
      </DetailItem>
      <DetailItem label="Description">
        <Markdown content={a.text} />
      </DetailItem>
    </DetailList>
  )
}

interface DecisionSummaryProps {
  finding: Finding
  project: Project
  canReopen: boolean
  onReopen: () => Promise<void>
}

function DecisionSummary({ finding: f, project: p, canReopen, onReopen }: DecisionSummaryProps) {
  const [reopening, setReopening] = useState(false)

  const handleReopen = async () => {
    setReopening(true)
    try {
      await onReopen()
    } finally {
      setReopening(false)
    }
  }

  if (f.why && f.by) {
    const left = f.expires ? daysUntil(f.expires) : null
    return (
      <Note tone={left !== null && left <= 7 ? 'warn' : 'info'} className="mt-3.5">
        <b>{STATUS_LABEL[f.status]}</b> by {getUser(f.by).name}
        {f.expires && left !== null && (
          <>
            {' · expires on '}
            <b>{formatDate(f.expires)}</b> ({left >= 0 ? `in ${left} days` : 'expired'})
          </>
        )}
        <br />
        {f.why}
        {canReopen && (
          <div className="mt-2.5">
            <Button variant="outline" size="lg" onClick={handleReopen} disabled={reopening}>
              {reopening && <Spinner data-icon="inline-start" />}
              {reopening ? 'Reopening...' : 'Reopen'}
            </Button>
          </div>
        )}
      </Note>
    )
  }
  if (f.status === 'resolved' && f.resolved) {
    return (
      <Note tone="ok" className="mt-3.5">
        Resolved on {formatDate(f.resolved)}: the inventory for commit <Mono>{p.commit}</Mono> no longer contains the affected version.
      </Note>
    )
  }
  return null
}
