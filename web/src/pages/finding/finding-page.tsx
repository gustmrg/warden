import { useState } from 'react'
import { Link, Navigate, useLocation, useParams } from 'react-router'
import { Button } from '@/components/ui/button'
import { FindingRow } from '@/components/finding-row'
import { Breadcrumb, Chips, DetailItem, DetailList, LinkButton, ListCard, Mono, Note, PaddedCard, PageHeader, SectionTitle, type BreadcrumbItem } from '@/components/page'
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

  const f = myFindings.find(x => x.id === id)
  if (!f) return <Navigate to="/fila" replace />

  const a = getAdvisory(f.adv)
  const p = getProject(f.project)
  const isMaintainer = hasRole(me, p, 'maintainer')
  const editable = isMaintainer && f.status === 'open'
  const others = myFindings.filter(x => x.adv === f.adv && x.id !== f.id)
  const stateFrom = (location.state as { from?: BreadcrumbItem[] } | null)?.from
  const fromItems: BreadcrumbItem[] = stateFrom?.length ? stateFrom : [{ label: 'Fila de correção', to: '/fila' }]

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
                Aceitar risco
              </Button>
              <Button variant="outline" size="lg" onClick={() => setDeciding('na')}>
                Não se aplica
              </Button>
            </>
          )
        }
      >
        <Chips className="mt-2 mb-4">
          <SeverityTag sev={a.sev} />
          <KevTag advisory={a} />
          <SlaTag finding={f} />
          {f.dev ? <Tag tone="muted">devDependency</Tag> : <Tag>Produção</Tag>}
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

      <SectionTitle>Histórico de auditoria</SectionTitle>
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
          <SectionTitle>Outros projetos com o mesmo aviso</SectionTitle>
          <ListCard>
            {others.map(x => (
              <FindingRow key={x.id} finding={x} showProject showOpenStatus />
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
      <DetailItem label="Pacote">
        <Mono>{f.pkg}</Mono>
      </DetailItem>
      <DetailItem label="Versão encontrada">
        <Mono>{f.ver}</Mono>
      </DetailItem>
      <DetailItem label="Versão corrigida">
        <Mono className="font-bold">{f.fix}</Mono>
      </DetailItem>
      <DetailItem label="Dependência">
        {f.direct ? (
          'Direta'
        ) : (
          <>
            Transitiva — introduzida por <Mono>{f.via}</Mono>
          </>
        )}
      </DetailItem>
      <DetailItem label="Manifest">
        <Mono>{f.manifest}</Mono>
      </DetailItem>
      <DetailItem label="Projeto">
        <Link to={`/projetos/${p.id}`} className="text-primary hover:underline">
          {p.name}
        </Link>{' '}
        · {getGroup(p.group).name}
      </DetailItem>
      <DetailItem label="Prazo de SLA">
        {sla ? (
          <>
            {formatDate(sla.due)} ({sla.days} dias a partir da detecção
            {sla.overdue ? (
              <>
                {' — '}
                <span className="font-semibold text-danger-text">vencido há {Math.abs(sla.left)} dias</span>
              </>
            ) : (
              ` — restam ${sla.left} dias`
            )}
            )
          </>
        ) : (
          'Sem SLA obrigatório (baixa / dev)'
        )}
      </DetailItem>
      <DetailItem label="Ticket externo">
        {f.ticket ? (
          <>
            <Mono>{f.ticket}</Mono> · <LinkButton onClick={simulateAction}>Abrir no issue tracker</LinkButton>
          </>
        ) : (
          <LinkButton onClick={simulateAction}>Vincular ticket (Jira / GitHub / GitLab)</LinkButton>
        )}
      </DetailItem>
      <DetailItem label="Evidência">
        Presente no inventário do commit <Mono>{p.commit}</Mono>, recebido em {formatDate(p.inventory)}
      </DetailItem>
      <DetailItem label="Aviso canônico">
        {a.sourceUrl ? (
          <a href={a.sourceUrl} target="_blank" rel="noreferrer" className="text-primary hover:underline">
            {f.adv}
          </a>
        ) : (
          f.adv
        )}
        {a.aliases.length > 0 && <span className="text-[12.5px] text-muted-foreground"> (aliases: {a.aliases.join(', ')})</span>} · publicado em{' '}
        {formatDate(a.published)} · fonte OSV.dev
      </DetailItem>
      <DetailItem label="CVSS / EPSS / KEV">
        CVSS {a.cvss ? a.cvss.toFixed(1) : 'N/I'} · EPSS {(a.epss * 100).toFixed(1)}% (30d) · {a.kev ? <b>No CISA KEV</b> : 'Fora do KEV'}
      </DetailItem>
      <DetailItem label="Descrição">
        <Markdown content={a.text} />
      </DetailItem>
    </DetailList>
  )
}

interface DecisionSummaryProps {
  finding: Finding
  project: Project
  canReopen: boolean
  onReopen: () => void
}

function DecisionSummary({ finding: f, project: p, canReopen, onReopen }: DecisionSummaryProps) {
  if (f.why && f.by) {
    const left = f.expires ? daysUntil(f.expires) : null
    return (
      <Note tone={left !== null && left <= 7 ? 'warn' : 'info'} className="mt-3.5">
        <b>{STATUS_LABEL[f.status]}</b> por {getUser(f.by).name}
        {f.expires && left !== null && (
          <>
            {' · expira em '}
            <b>{formatDate(f.expires)}</b> ({left >= 0 ? `em ${left} dias` : 'expirado'})
          </>
        )}
        <br />
        {f.why}
        {canReopen && (
          <div className="mt-2.5">
            <Button variant="outline" size="lg" onClick={onReopen}>
              Reabrir
            </Button>
          </div>
        )}
      </Note>
    )
  }
  if (f.status === 'resolved' && f.resolved) {
    return (
      <Note tone="ok" className="mt-3.5">
        Resolvida em {formatDate(f.resolved)}: o inventário do commit <Mono>{p.commit}</Mono> não contém mais a versão afetada.
      </Note>
    )
  }
  return null
}

