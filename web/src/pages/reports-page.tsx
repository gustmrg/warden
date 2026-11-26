import { useEffect, useState, type ReactNode } from 'react'
import { Link, Navigate, useLocation, useSearchParams } from 'react-router'
import { toast } from 'sonner'
import { CircleCheckIcon, DownloadIcon, ShieldAlertIcon, ShieldCheckIcon, TimerIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableFooter, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Empty, ListCard, Muted, Mono, PageHeader, PaddedCard, Row, RowSide, RowTitle, SectionTitle, Stat, Stats } from '@/components/page'
import { Segmented } from '@/components/segmented'
import { KevTag, SeverityTag, Tag } from '@/components/tags'
import { daysUntil, formatDate, relativeTime } from '@/lib/dates'
import { downloadReportApi, fetchReportSummaryApi } from '@/lib/api'
import { hasRole, isMaintainerSomewhere } from '@/lib/domain'
import { cn } from '@/lib/utils'
import { RemediationTrend } from '@/pages/reports/remediation-trend'
import { useSession } from '@/providers/session'
import type { ReportAcceptedRisk, ReportClient, ReportMetrics, ReportSummary, Severity } from '@/types/domain'

type RiskFilter = 'all' | 'expiring' | 'expired'

const COUNTED_SEVERITIES = ['critical', 'high', 'medium'] as const satisfies readonly Severity[]

/** Riskiest clients first: overdue SLA, then exploited (KEV), then critical findings. */
const byRisk = (a: ReportClient, b: ReportClient) =>
  b.slaOverdue - a.slaOverdue || b.kev - a.kev || b.critical - a.critical || a.name.localeCompare(b.name)

const DAY_MS = 864e5

/** Uses the exact expiration instant, like the API counts, so filters and stat cards agree. */
function riskState(r: ReportAcceptedRisk, soonDays: number): { filter: RiskFilter; left: number | null } {
  if (!r.expiresAt) return { filter: 'all', left: null }
  const msLeft = new Date(r.expiresAt).getTime() - Date.now()
  return { filter: msLeft < 0 ? 'expired' : msLeft <= soonDays * DAY_MS ? 'expiring' : 'all', left: daysUntil(r.expiresAt) }
}

export function ReportsPage() {
  const { me, groups, myProjects, findings } = useSession()
  const { pathname, search } = useLocation()
  const [params, setParams] = useSearchParams()
  const [loaded, setLoaded] = useState<{ groupFilter: string; report: ReportSummary | null; error: string | null } | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const [exporting, setExporting] = useState<'csv' | 'pdf' | null>(null)
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('all')
  const from = [{ label: 'Reports', to: pathname + search }]
  const groupFilter = params.get('client') ?? ALL
  const groupId = groupFilter === ALL ? undefined : groupFilter
  const maintainer = isMaintainerSomewhere(me)

  // `findings` changes whenever the session reloads after a live update, so the
  // report refreshes together with the rest of the dashboard.
  useEffect(() => {
    if (!maintainer) return
    let active = true
    fetchReportSummaryApi(groupFilter === ALL ? undefined : groupFilter)
      .then((report) => {
        if (active) setLoaded({ groupFilter, report, error: null })
      })
      .catch((err: unknown) => {
        const error = err instanceof Error ? err.message : 'Failed to load the report'
        // Keep the last good report on a failed background refresh.
        if (active) setLoaded((prev) => (prev?.groupFilter === groupFilter && prev.report ? prev : { groupFilter, report: null, error }))
      })
    return () => {
      active = false
    }
  }, [maintainer, groupFilter, findings, reloadKey])

  if (!maintainer) return <Navigate to="/vulnerabilities" replace />

  // Never show the previous client's numbers while the new scope loads.
  const current = loaded?.groupFilter === groupFilter ? loaded : null
  const report = current?.report ?? null
  const error = current?.error ?? null

  const myGroups = groups.filter((g) => myProjects.some((p) => p.group === g.id && hasRole(me, p, 'maintainer')))
  const setClient = (v: string) => setParams(v === ALL ? {} : { client: v }, { replace: true })

  const exportReport = async (format: 'csv' | 'pdf') => {
    setExporting(format)
    try {
      const { blob, filename } = await downloadReportApi(format, groupId)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to export ${format.toUpperCase()}`)
    } finally {
      setExporting(null)
    }
  }

  const exportButton = (format: 'csv' | 'pdf') => (
    <Button
      variant={format === 'csv' ? 'outline' : 'default'}
      size="lg"
      disabled={!report || exporting !== null}
      onClick={() => exportReport(format)}
    >
      {exporting === format ? <Spinner /> : <DownloadIcon />}
      Export {format.toUpperCase()}
    </Button>
  )

  return (
    <>
      <PageHeader
        title="Reports"
        sub="Executive overview by client: SLA posture, remediation speed, and accepted risks for audits (PCI DSS / BACEN)."
        actions={
          <>
            <FilterSelect
              label="Client"
              value={groupFilter}
              onChange={setClient}
              options={[[ALL, 'All clients'], ...myGroups.map((g) => [g.id, g.name] as [string, string])]}
            />
            {exportButton('csv')}
            {exportButton('pdf')}
          </>
        }
      />

      {!report ? (
        error ? (
          <PaddedCard className="text-center">
            <p className="mb-3 text-[13.5px] text-muted-foreground">{error}</p>
            <Button variant="outline" onClick={() => setReloadKey((k) => k + 1)}>
              Try again
            </Button>
          </PaddedCard>
        ) : (
          <ReportSkeleton />
        )
      ) : (
        <ReportBody report={report} from={from} scoped={groupId !== undefined} onSelectClient={setClient} riskFilter={riskFilter} onRiskFilter={setRiskFilter} />
      )}
    </>
  )
}

function ReportBody({
  report,
  from,
  scoped,
  onSelectClient,
  riskFilter,
  onRiskFilter,
}: {
  report: ReportSummary
  from: { label: string; to: string }[]
  scoped: boolean
  onSelectClient: (id: string) => void
  riskFilter: RiskFilter
  onRiskFilter: (f: RiskFilter) => void
}) {
  const t = report.totals
  const clients = [...report.clients].sort(byRisk)
  const soon = report.expiringSoonDays
  const risks = report.acceptedRisks.map((r) => ({ risk: r, ...riskState(r, soon) }))
  const expired = t.acceptedExpired
  const expiring = t.acceptedExpiringSoon
  const visibleRisks = riskFilter === 'all' ? risks : risks.filter((r) => r.filter === riskFilter)

  return (
    <>
      <p className="-mt-2.5 mb-4 text-[12.5px] text-muted-foreground">
        {report.scope} · updated {relativeTime(report.generatedAt).toLowerCase()} · SLA deadlines follow your organization policy
      </p>

      <Stats>
        <Stat
          value={t.openProduction}
          label={<>Open in production{t.kev > 0 && <> · <b className="font-semibold">{t.kev} KEV</b></>}</>}
          icon={<ShieldAlertIcon />}
          tone={t.kev > 0 ? 'danger' : 'default'}
        />
        <Stat
          value={t.slaTracked ? `${t.withinSlaPct}%` : '—'}
          label={t.slaTracked ? `Within SLA · ${t.slaOverdue} overdue` : 'Within SLA · nothing tracked'}
          icon={<CircleCheckIcon />}
          tone={!t.slaTracked ? 'default' : slaTone(t.withinSlaPct)}
        />
        <Stat
          value={t.mttrDays === null ? '—' : `${t.mttrDays} days`}
          label={`Mean time to remediate · ${t.resolvedInWindow} fixed in ${report.mttrWindowDays}d`}
          icon={<TimerIcon />}
        />
        <Stat
          value={t.acceptedRisks}
          label={expired ? `Accepted risks · ${expired} expired, ${expiring} expiring` : `Accepted risks · ${expiring} expiring in ${soon}d`}
          icon={<ShieldCheckIcon />}
          tone={expired ? 'danger' : expiring ? 'warn' : 'default'}
        />
      </Stats>

      <RemediationTrend trend={report.trend} />

      <SectionTitle>{scoped ? 'Client summary' : 'Summary by client'}</SectionTitle>
      <Card className="gap-0 py-0">
        {clients.length === 0 ? (
          <Empty>No projects you maintain in this scope yet.</Empty>
        ) : (
          <Table className="text-[13px]">
            <TableHeader className="bg-subtle">
              <TableRow className="hover:bg-transparent">
                <Th>Client</Th>
                <Th numeric>Open</Th>
                <Th numeric>KEV</Th>
                <Th numeric>Critical</Th>
                <Th numeric>High</Th>
                <Th numeric>Medium</Th>
                <Th>SLA compliance</Th>
                <Th numeric>MTTR</Th>
                <Th numeric>Accepted</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {clients.map((c) => (
                <ClientRow key={c.id} client={c} canDrillDown={!scoped} onSelect={() => onSelectClient(c.id)} />
              ))}
            </TableBody>
            {clients.length > 1 && (
              <TableFooter className="bg-subtle/60">
                <MetricsCells label="All clients" m={t} />
              </TableFooter>
            )}
          </Table>
        )}
      </Card>

      <div className="mt-5.5 mb-2 flex flex-wrap items-center gap-2">
        <h2 className="flex-1 text-sm font-semibold whitespace-nowrap">Accepted risks</h2>
        {risks.length > 0 && (
          <Segmented
            value={riskFilter}
            onChange={(v) => onRiskFilter(v as RiskFilter)}
            options={[
              ['all', `All (${risks.length})`],
              ['expiring', `Expiring in ${soon}d (${expiring})`],
              ['expired', `Expired (${expired})`],
            ]}
          />
        )}
      </div>
      <ListCard>
        {visibleRisks.length ? (
          visibleRisks.map(({ risk, left }) => (
            <Row key={risk.findingId} to={`/vulnerabilities/${risk.findingId}`} state={{ from }}>
              <div className="min-w-0 flex-1">
                <RowTitle className="flex flex-wrap items-center gap-1.5">
                  <Mono>
                    {risk.package}@{risk.version}
                  </Mono>
                  <span>· {risk.advisoryId}</span>
                  <SeverityTag sev={risk.severity} compact />
                  {risk.inKev && <KevTag />}
                </RowTitle>
                <Muted className="mt-0.5">
                  {risk.clientName} / {risk.projectName}
                </Muted>
                {risk.justification && <Muted className="mt-1 text-text-secondary">“{risk.justification}”</Muted>}
              </div>
              <RowSide>
                <ExpiryTag expiresAt={risk.expiresAt} left={left} soonDays={soon} />
                {risk.decidedBy && <div>Decided by {risk.decidedBy}</div>}
              </RowSide>
            </Row>
          ))
        ) : (
          <Empty>
            {risks.length ? 'No accepted risks match this filter.' : 'No active accepted risks in the selected scope.'}
          </Empty>
        )}
      </ListCard>
    </>
  )
}

function ClientRow({ client, canDrillDown, onSelect }: { client: ReportClient; canDrillDown: boolean; onSelect: () => void }) {
  const label = canDrillDown ? (
    <button type="button" onClick={onSelect} className="text-left font-bold hover:underline focus-visible:underline focus-visible:outline-none">
      {client.name}
    </button>
  ) : (
    <span className="font-bold">{client.name}</span>
  )
  return (
    <TableRow className="hover:bg-transparent">
      <MetricsCells label={label} m={client} groupId={client.id} />
    </TableRow>
  )
}

/** Shared cells for a client row and the totals footer; counts link to the matching findings when a client is known. */
function MetricsCells({ label, m, groupId }: { label: ReactNode; m: ReportMetrics; groupId?: string }) {
  const findingsLink = (extra: Record<string, string>) =>
    groupId ? `/vulnerabilities?${new URLSearchParams({ group: groupId, scope: 'prod', ...extra })}` : undefined
  return (
    <>
      <TableCell className="px-3.5 py-2.75">
        {label}
        <div className="text-[12px] text-muted-foreground">
          {m.projects} {m.projects === 1 ? 'project' : 'projects'}
        </div>
      </TableCell>
      <Num>
        <Linked to={findingsLink({})}>{m.openProduction}</Linked>
      </Num>
      <Num>{m.kev ? <KevTag>{m.kev}</KevTag> : 0}</Num>
      {COUNTED_SEVERITIES.map((sev) => (
        <Num key={sev}>
          {m[sev] ? (
            <Linked to={findingsLink({ sev })}>
              <SeverityTag sev={sev} compact>
                {m[sev]}
              </SeverityTag>
            </Linked>
          ) : (
            0
          )}
        </Num>
      ))}
      <TableCell className="px-3.5 py-2.75">
        <SlaBar m={m} overdueLink={findingsLink({ sla: 'overdue' })} />
      </TableCell>
      <Num>{m.mttrDays === null ? '—' : `${m.mttrDays}d`}</Num>
      <Num>
        {m.acceptedExpired ? (
          <Tag tone="danger" title={`${m.acceptedExpired} expired`}>{m.acceptedRisks}</Tag>
        ) : m.acceptedExpiringSoon ? (
          <Tag tone="warn" title={`${m.acceptedExpiringSoon} expiring soon`}>{m.acceptedRisks}</Tag>
        ) : (
          m.acceptedRisks
        )}
      </Num>
    </>
  )
}

function SlaBar({ m, overdueLink }: { m: ReportMetrics; overdueLink?: string }) {
  if (!m.slaTracked) return <span className="text-[12.5px] text-muted-foreground">Nothing tracked</span>
  const tone = slaTone(m.withinSlaPct)
  return (
    <div className="flex min-w-40 items-center gap-2.5">
      <div
        className="h-1.5 w-20 shrink-0 overflow-hidden rounded-full bg-subtle"
        role="meter"
        aria-label="Within SLA"
        aria-valuenow={m.withinSlaPct}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <div
          className={cn('h-full rounded-full', tone === 'ok' ? 'bg-ok-text' : tone === 'warn' ? 'bg-warn-text' : 'bg-danger-text')}
          style={{ width: `${m.withinSlaPct}%` }}
        />
      </div>
      <span className="font-semibold tabular-nums">{m.withinSlaPct}%</span>
      {m.slaOverdue > 0 && (
        <Linked to={overdueLink}>
          <Tag tone="danger">{m.slaOverdue} overdue</Tag>
        </Linked>
      )}
    </div>
  )
}

function ExpiryTag({ expiresAt, left, soonDays }: { expiresAt: string | null; left: number | null; soonDays: number }) {
  if (!expiresAt || left === null) return <Tag tone="muted">No expiration</Tag>
  if (left < 0) return <Tag tone="danger">Expired on {formatDate(expiresAt)}</Tag>
  return (
    <Tag tone={left <= soonDays ? 'warn' : 'info'}>
      Expires on {formatDate(expiresAt)} ({left}d)
    </Tag>
  )
}

function ReportSkeleton() {
  return (
    <div aria-busy aria-label="Loading report">
      <Stats>
        {[0, 1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-16.5 rounded-lg" />
        ))}
      </Stats>
      <Skeleton className="h-56 rounded-xl" />
      <Skeleton className="mt-5.5 h-40 rounded-xl" />
    </div>
  )
}

const slaTone = (pct: number) => (pct >= 90 ? 'ok' : pct >= 80 ? 'warn' : 'danger')

function Linked({ to, children }: { to?: string; children: ReactNode }) {
  if (!to) return <>{children}</>
  return (
    <Link to={to} className="rounded-sm hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none">
      {children}
    </Link>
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
