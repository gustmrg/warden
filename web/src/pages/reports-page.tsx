import type { ReactNode } from 'react'
import { useLocation, useSearchParams } from 'react-router'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Empty, ListCard, Muted, Mono, PageHeader, Row, RowSide, RowTitle, SectionTitle, Stat, Stats } from '@/components/page'
import { KevTag, SeverityTag, Tag } from '@/components/tags'
import { daysUntil, formatDate } from '@/lib/dates'
import { getAdvisory, getGroup, getProject, getUser, isOverdue, slaInfo } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Finding, Severity } from '@/types/domain'

const COUNTED_SEVERITIES: Severity[] = ['critical', 'high', 'medium']

export function ReportsPage() {
  const { groups, myProjects, findings } = useSession()
  const { pathname, search } = useLocation()
  const [params, setParams] = useSearchParams()
  const from = [{ label: 'Relatórios', to: pathname + search }]
  const groupFilter = params.get('cliente') ?? ALL

  const myGroups = groups.filter(g => myProjects.some(p => p.group === g.id))
  const selectedGroups = groupFilter === ALL ? myGroups : myGroups.filter(g => g.id === groupFilter)
  const scopedProjects = myProjects.filter(p => selectedGroups.some(g => g.id === p.group))
  const scopedIds = new Set(scopedProjects.map(p => p.id))
  const scoped = findings.filter(f => scopedIds.has(f.project))

  const openProd = scoped.filter(f => f.status === 'open' && !f.dev)
  const withSla = openProd.filter(f => slaInfo(f))
  const slaPct = withSla.length ? Math.round((withSla.filter(f => !isOverdue(f)).length / withSla.length) * 100) : 100
  const accepted = scoped.filter(f => f.status === 'accepted')
  const expiringSoon = accepted.filter(f => f.expires && daysUntil(f.expires) <= 7).length

  const onGroupChange = (v: string) => setParams(v === ALL ? {} : { cliente: v }, { replace: true })

  return (
    <>
      <PageHeader
        title="Relatórios"
        sub="Visão executiva por cliente, aderência a SLA e conformidade (PCI DSS / BACEN)."
        actions={
          <>
            <FilterSelect
              label="Cliente"
              value={groupFilter}
              onChange={onGroupChange}
              options={[[ALL, 'Todos os clientes'], ...myGroups.map(g => [g.id, g.name] as [string, string])]}
            />
            <Button variant="outline" size="lg" onClick={() => toast('Relatório CSV exportado (simulado)')}>
              Exportar CSV
            </Button>
            <Button size="lg" onClick={() => toast('Relatório PDF gerado (simulado)')}>
              Exportar PDF
            </Button>
          </>
        }
      />

      <Stats>
        <Stat value={openProd.length} label="Abertas em produção" />
        <Stat value={`${slaPct}%`} label="Dentro do SLA" tone={slaPct < 80 ? 'danger' : 'ok'} />
        <Stat value="11 dias" label="Tempo médio de correção" />
        <Stat value={accepted.length} label={`Riscos aceitos (${expiringSoon} vencendo)`} tone={expiringSoon ? 'warn' : 'default'} />
      </Stats>

      <SectionTitle>Resumo por cliente</SectionTitle>
      <Card className="gap-0 py-0">
        <Table className="text-[13px]">
          <TableHeader className="bg-subtle">
            <TableRow className="hover:bg-transparent">
              <Th>Cliente</Th>
              <Th>Conformidade</Th>
              <Th numeric>Projetos</Th>
              <Th numeric>KEV</Th>
              <Th numeric>Crítica</Th>
              <Th numeric>Alta</Th>
              <Th numeric>Média</Th>
              <Th numeric>SLA vencido</Th>
            </TableRow>
          </TableHeader>
          <TableBody>
            {selectedGroups.map(g => {
              const projectIds = new Set(scopedProjects.filter(p => p.group === g.id).map(p => p.id))
              const open = scoped.filter(f => projectIds.has(f.project) && f.status === 'open')
              const kev = open.filter(f => getAdvisory(f.adv).kev).length
              const overdue = open.filter(isOverdue).length
              return (
                <TableRow key={g.id} className="hover:bg-transparent">
                  <TableCell className="px-3.5 py-2.75 font-bold">{g.name}</TableCell>
                  <TableCell className="px-3.5 py-2.75 text-[12.5px] text-muted-foreground">{g.compliance}</TableCell>
                  <Num>{projectIds.size}</Num>
                  <Num>{kev ? <KevTag>{kev}</KevTag> : 0}</Num>
                  {COUNTED_SEVERITIES.map(sev => (
                    <Num key={sev}>
                      <SeverityCount findings={open} sev={sev} />
                    </Num>
                  ))}
                  <Num>{overdue ? <Tag tone="danger">{overdue}</Tag> : <Tag tone="ok">Em dia</Tag>}</Num>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </Card>

      <SectionTitle>Riscos aceitos ativos</SectionTitle>
      <ListCard>
        {accepted.length ? (
          accepted.map(f => {
            const p = getProject(f.project)
            const left = f.expires ? daysUntil(f.expires) : null
            return (
              <Row key={f.id} to={`/vulnerabilidades/${f.id}`} state={{ from }}>
                <div className="min-w-0 flex-1">
                  <RowTitle>
                    <Mono>{f.pkg}</Mono> · {f.adv}{' '}
                    <span className="text-[12.5px] font-normal text-muted-foreground">
                      ({getGroup(p.group).name} / {p.name})
                    </span>
                  </RowTitle>
                  <Muted>{f.why}</Muted>
                </div>
                <RowSide>
                  {f.expires && left !== null && (
                    <Tag tone={left <= 7 ? 'warn' : 'info'}>
                      Expira em {formatDate(f.expires)} ({left}d)
                    </Tag>
                  )}
                  {f.by && <div>Decidido por {getUser(f.by).name}</div>}
                </RowSide>
              </Row>
            )
          })
        ) : (
          <Empty>Nenhum risco aceito ativo no escopo selecionado.</Empty>
        )}
      </ListCard>
    </>
  )
}

function Th({ children, numeric }: { children: ReactNode; numeric?: boolean }) {
  return (
    <TableHead
      className={`h-auto px-3.5 py-2.5 text-[11.5px] font-semibold tracking-wide text-muted-foreground uppercase ${numeric ? 'text-right' : ''}`}
    >
      {children}
    </TableHead>
  )
}

function Num({ children }: { children: ReactNode }) {
  return <TableCell className="px-3.5 py-2.75 text-right tabular-nums">{children}</TableCell>
}

function SeverityCount({ findings, sev }: { findings: Finding[]; sev: Severity }) {
  const n = findings.filter(f => getAdvisory(f.adv).sev === sev).length
  return n ? (
    <SeverityTag sev={sev} compact>
      {n}
    </SeverityTag>
  ) : (
    0
  )
}
