import type { ReactNode } from 'react'
import { useLocation, useSearchParams } from 'react-router'
import { toast } from 'sonner'
import { CircleCheckIcon, ShieldAlertIcon, ShieldCheckIcon, TimerIcon } from 'lucide-react'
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
  const from = [{ label: 'Reports', to: pathname + search }]
  const groupFilter = params.get('client') ?? ALL

  const myGroups = groups.filter((g) => myProjects.some((p) => p.group === g.id))
  const selectedGroups = groupFilter === ALL ? myGroups : myGroups.filter((g) => g.id === groupFilter)
  const scopedProjects = myProjects.filter((p) => selectedGroups.some((g) => g.id === p.group))
  const scopedIds = new Set(scopedProjects.map((p) => p.id))
  const scoped = findings.filter((f) => scopedIds.has(f.project))

  const openProd = scoped.filter((f) => f.status === 'open' && !f.dev)
  const withSla = openProd.filter((f) => slaInfo(f))
  const slaPct = withSla.length ? Math.round((withSla.filter((f) => !isOverdue(f)).length / withSla.length) * 100) : 100
  const accepted = scoped.filter((f) => f.status === 'accepted')
  const expiringSoon = accepted.filter((f) => f.expires && daysUntil(f.expires) <= 7).length

  const onGroupChange = (v: string) => setParams(v === ALL ? {} : { client: v }, { replace: true })

  return (
    <>
      <PageHeader
        title="Reports"
        sub="Executive overview by client, SLA compliance, and audit readiness (PCI DSS / BACEN)."
        actions={
          <>
            <FilterSelect
              label="Client"
              value={groupFilter}
              onChange={onGroupChange}
              options={[[ALL, 'All clients'], ...myGroups.map((g) => [g.id, g.name] as [string, string])]}
            />
            <Button variant="outline" size="lg" onClick={() => toast('CSV report exported (simulated)')}>
              Export CSV
            </Button>
            <Button size="lg" onClick={() => toast('PDF report generated (simulated)')}>
              Export PDF
            </Button>
          </>
        }
      />

      <Stats>
        <Stat value={openProd.length} label="Open in production" icon={<ShieldAlertIcon />} />
        <Stat value={`${slaPct}%`} label="Within SLA" icon={<CircleCheckIcon />} tone={slaPct < 80 ? 'danger' : 'ok'} />
        <Stat value="11 days" label="Mean time to remediate" icon={<TimerIcon />} />
        <Stat
          value={accepted.length}
          label={`Accepted risks (${expiringSoon} expiring)`}
          icon={<ShieldCheckIcon />}
          tone={expiringSoon ? 'warn' : 'default'}
        />
      </Stats>

      <SectionTitle>Summary by client</SectionTitle>
      <Card className="gap-0 py-0">
        <Table className="text-[13px]">
          <TableHeader className="bg-subtle">
            <TableRow className="hover:bg-transparent">
              <Th>Client</Th>
              <Th>Compliance</Th>
              <Th numeric>Projects</Th>
              <Th numeric>KEV</Th>
              <Th numeric>Critical</Th>
              <Th numeric>High</Th>
              <Th numeric>Medium</Th>
              <Th numeric>SLA overdue</Th>
            </TableRow>
          </TableHeader>
          <TableBody>
            {selectedGroups.map((g) => {
              const projectIds = new Set(scopedProjects.filter((p) => p.group === g.id).map((p) => p.id))
              const open = scoped.filter((f) => projectIds.has(f.project) && f.status === 'open')
              const kev = open.filter((f) => getAdvisory(f.adv).kev).length
              const overdue = open.filter(isOverdue).length
              return (
                <TableRow key={g.id} className="hover:bg-transparent">
                  <TableCell className="px-3.5 py-2.75 font-bold">{g.name}</TableCell>
                  <TableCell className="px-3.5 py-2.75 text-[12.5px] text-muted-foreground">{g.compliance}</TableCell>
                  <Num>{projectIds.size}</Num>
                  <Num>{kev ? <KevTag>{kev}</KevTag> : 0}</Num>
                  {COUNTED_SEVERITIES.map((sev) => (
                    <Num key={sev}>
                      <SeverityCount findings={open} sev={sev} />
                    </Num>
                  ))}
                  <Num>{overdue ? <Tag tone="danger">{overdue}</Tag> : <Tag tone="ok">On track</Tag>}</Num>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </Card>

      <SectionTitle>Active accepted risks</SectionTitle>
      <ListCard>
        {accepted.length ? (
          accepted.map((f) => {
            const p = getProject(f.project)
            const left = f.expires ? daysUntil(f.expires) : null
            return (
              <Row key={f.id} to={`/vulnerabilities/${f.id}`} state={{ from }}>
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
                      Expires on {formatDate(f.expires)} ({left}d)
                    </Tag>
                  )}
                  {f.by && <div>Decided by {getUser(f.by).name}</div>}
                </RowSide>
              </Row>
            )
          })
        ) : (
          <Empty>No active accepted risks in the selected scope.</Empty>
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
  const n = findings.filter((f) => getAdvisory(f.adv).sev === sev).length
  return n ? (
    <SeverityTag sev={sev} compact>
      {n}
    </SeverityTag>
  ) : (
    0
  )
}
