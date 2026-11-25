import { Link2Icon } from 'lucide-react'
import { Chips, Mono, Muted, Row, RowSide, RowTitle, type BreadcrumbItem } from '@/components/page'
import { KevTag, SeverityTag, SlaTag, StatusTag, Tag } from '@/components/tags'
import { daysUntil } from '@/lib/dates'
import { getAdvisory, getProject } from '@/lib/domain'
import { formatTicketLabel } from '@/lib/remediation'
import type { Finding } from '@/types/domain'

interface FindingRowProps {
  finding: Finding
  showProject?: boolean
  showOpenStatus?: boolean
  from?: BreadcrumbItem[]
}

export function FindingRow({ finding: f, showProject, showOpenStatus, from }: FindingRowProps) {
  const a = getAdvisory(f.adv)
  const showStatus = f.status !== 'open' || showOpenStatus
  const expiresIn = f.status === 'accepted' && f.expires ? daysUntil(f.expires) : null

  return (
    <Row to={`/vulnerabilities/${f.id}`} state={from ? { from } : undefined} className="items-start">
      <div className="w-17 shrink-0 pt-px">
        <SeverityTag sev={a.sev} />
      </div>
      <div className="min-w-0 flex-1">
        <RowTitle>
          <Mono>{f.pkg}</Mono>{' '}
          <Mono className="font-normal text-muted-foreground">
            {f.ver} → {f.fix}
          </Mono>
          {f.dev && (
            <Tag tone="muted" className="ml-1">
              dev
            </Tag>
          )}
        </RowTitle>
        <Muted>
          {f.adv} · {a.title}
        </Muted>
        <Muted className="mt-0.5 text-[11.5px]">
          {!f.direct && f.via ? (
            <>
              Transitive via <Mono className="text-[11.5px]">{f.via}</Mono>
            </>
          ) : f.direct ? (
            'Direct'
          ) : (
            'Transitive'
          )}{' '}
          · <Mono className="text-[11.5px]">{f.manifest}</Mono>
        </Muted>
      </div>
      <RowSide>
        <Chips className="justify-end">
          <KevTag advisory={a} />
          <SlaTag finding={f} />
          {f.ticket && (
            <Tag tone="info" className="inline-flex items-center gap-1 font-mono">
              <Link2Icon className="size-2.5" />
              {formatTicketLabel(f.ticket)}
            </Tag>
          )}
          {expiresIn !== null && expiresIn <= 7 && <Tag tone="warn">Expires in {expiresIn}d</Tag>}
          {showStatus && <StatusTag status={f.status} />}
        </Chips>
        <div className="tabular-nums">
          {showProject && `${getProject(f.project).name} · `}EPSS {(a.epss * 100).toFixed(1)}%
        </div>
      </RowSide>
    </Row>
  )
}
