import { Fragment, useState, type ReactNode } from 'react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router'
import { ChevronDownIcon, ChevronRightIcon, SearchIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Chips, Empty, Mono, Note, PageHeader, Stat, Stats, type BreadcrumbItem } from '@/components/page'
import { Segmented } from '@/components/segmented'
import { KevTag, SeverityTag, SlaTag, StatusTag, Tag } from '@/components/tags'
import { daysUntil } from '@/lib/dates'
import { SEVERITY_LABEL, STATUS_LABEL, byPriority, getAdvisory, getProject, isStale, slaInfo } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Finding, Severity } from '@/types/domain'

type ViewMode = 'flat' | 'grouped'

const DEFAULT_FILTERS = {
  q: '',
  group: ALL,
  project: ALL,
  sev: ALL,
  scope: ALL,
  sla: ALL,
  status: 'open',
  view: 'flat' as ViewMode,
  page: '1',
  pageSize: '25',
}
type Filters = typeof DEFAULT_FILTERS

function readFilters(params: URLSearchParams): Filters {
  const f: Filters = { ...DEFAULT_FILTERS }
  for (const key of Object.keys(f) as (keyof Filters)[]) {
    const val = params.get(key)
    if (val !== null) (f as Record<string, string>)[key] = val
  }
  if (f.view !== 'flat' && f.view !== 'grouped') f.view = 'flat'
  return f
}

function matches(x: Finding, f: Filters, q: string): boolean {
  const a = getAdvisory(x.adv)
  const p = getProject(x.project)
  const sla = slaInfo(x)
  const open = x.status === 'open'
  if (f.group !== ALL && p.group !== f.group) return false
  if (f.project !== ALL && x.project !== f.project) return false
  if (f.sev !== ALL && a.sev !== f.sev) return false
  if (f.status !== ALL && x.status !== f.status) return false
  if (f.scope === 'prod' && x.dev) return false
  if (f.scope === 'dev' && !x.dev) return false
  if (f.sla === 'overdue' && !(open && sla?.overdue)) return false
  if (f.sla === 'soon' && !(open && (sla?.overdue || sla?.soon))) return false
  if (q && ![x.pkg, x.adv, a.title, p.name, x.via ?? '', x.manifest].some((s) => s.toLowerCase().includes(q))) return false
  return true
}

const SEV_ORDER: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 }

interface PackageGroup {
  key: string
  projectId: string
  projectName: string
  pkg: string
  ver: string
  recommendedFix: string
  dev: boolean
  direct: boolean
  via: string | null
  maxSev: Severity
  hasKev: boolean
  maxEpss: number
  primaryFinding: Finding
  findings: Finding[]
}

function groupByPackage(findings: Finding[]): PackageGroup[] {
  const map = new Map<string, Finding[]>()
  for (const f of findings) {
    const key = `${f.project}::${f.pkg}::${f.ver}`
    const arr = map.get(key) ?? []
    arr.push(f)
    map.set(key, arr)
  }

  const groups: PackageGroup[] = []
  for (const [key, items] of map) {
    items.sort(byPriority)
    const primary = items[0]!
    let maxSev: Severity = 'unknown'
    let hasKev = false
    let maxEpss = 0
    const fixes: string[] = []

    for (const item of items) {
      const adv = getAdvisory(item.adv)
      if (SEV_ORDER[adv.sev] > SEV_ORDER[maxSev]) maxSev = adv.sev
      if (adv.kev) hasKev = true
      if (adv.epss > maxEpss) maxEpss = adv.epss
      if (item.fix && item.fix !== 'no fix') fixes.push(item.fix)
    }

    // Pick highest semver-like fix string so one upgrade resolves all CVEs in the group
    fixes.sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
    const recommendedFix = fixes[fixes.length - 1] ?? 'no fix'

    groups.push({
      key,
      projectId: primary.project,
      projectName: getProject(primary.project).name,
      pkg: primary.pkg,
      ver: primary.ver,
      recommendedFix,
      dev: items.every((i) => i.dev),
      direct: items.some((i) => i.direct),
      via: primary.via,
      maxSev,
      hasKev,
      maxEpss,
      primaryFinding: primary,
      findings: items,
    })
  }

  return groups.sort((a, b) => byPriority(a.primaryFinding, b.primaryFinding))
}

export function VulnerabilitiesPage() {
  const { groups, myFindings, myProjects, loading, apiError } = useSession()
  const { pathname, search } = useLocation()
  const [params, setParams] = useSearchParams()
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set())
  const filters = readFilters(params)
  const from: BreadcrumbItem[] = [{ label: 'Vulnerabilities', to: pathname + search }]

  const setFilter = (key: keyof Filters, value: string) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (value === DEFAULT_FILTERS[key]) next.delete(key)
        else next.set(key, value)
        if (key === 'group') next.delete('project')
        if (key !== 'page') next.delete('page')
        return next
      },
      { replace: true },
    )

  const open = myFindings.filter((f) => f.status === 'open')
  const kev = open.filter((f) => getAdvisory(f.adv).kev).length
  const overdue = open.filter((f) => slaInfo(f)?.overdue).length
  const critical = open.filter((f) => getAdvisory(f.adv).sev === 'critical').length
  const stale = myProjects.filter(isStale).length
  const myGroups = groups.filter((g) => myProjects.some((p) => p.group === g.id))
  const availableProjects = myProjects
    .filter((p) => filters.group === ALL || p.group === filters.group)
    .sort((a, b) => a.name.localeCompare(b.name))

  const q = filters.q.trim().toLowerCase()
  const list = myFindings.filter((x) => matches(x, filters, q)).sort(byPriority)
  const packageGroups = filters.view === 'grouped' ? groupByPackage(list) : []

  const pageSize = Math.max(10, Number.parseInt(filters.pageSize, 10) || 25)
  const totalItems = filters.view === 'grouped' ? packageGroups.length : list.length
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize))
  const currentPage = Math.min(Math.max(1, Number.parseInt(filters.page, 10) || 1), totalPages)
  const startIdx = (currentPage - 1) * pageSize
  const endIdx = Math.min(startIdx + pageSize, totalItems)

  const pagedFlat = filters.view === 'flat' ? list.slice(startIdx, endIdx) : []
  const pagedGroups = filters.view === 'grouped' ? packageGroups.slice(startIdx, endIdx) : []
  const showStatusCol = filters.status !== 'open'

  const toggleGroup = (key: string) => {
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        sub="Prioritized by active exploitation (KEV), production risk (EPSS + severity), and dev dependencies last."
        actions={
          <Segmented
            value={filters.view}
            onChange={(v) => setFilter('view', v)}
            options={[
              ['flat', 'List'],
              ['grouped', 'By package'],
            ]}
          />
        }
      />
      {apiError && (
        <Note tone="warn" className="mb-4">
          Unable to connect to the API ({apiError}). Make sure the backend is running at{' '}
          <code className="font-mono">http://localhost:3001</code>.
        </Note>
      )}
      <Stats>
        <Stat value={open.length} label="Open" />
        <Stat value={kev} label="In CISA KEV" tone={kev ? 'danger' : 'default'} />
        <Stat value={overdue} label="SLA overdue" tone={overdue ? 'danger' : 'default'} />
        <Stat value={critical} label="Critical" tone={critical ? 'danger' : 'default'} />
        <Stat value={stale} label="Stale inventory" tone={stale ? 'warn' : 'default'} />
      </Stats>

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative min-w-47.5 flex-1">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="search"
            aria-label="Search"
            placeholder="Search package, CVE, or project"
            value={filters.q}
            onChange={(e) => setFilter('q', e.target.value)}
            className="pl-8"
          />
        </div>
        {myGroups.length > 1 && (
          <FilterSelect
            label="Client"
            value={filters.group}
            onChange={(v) => setFilter('group', v)}
            options={[[ALL, 'All clients'], ...myGroups.map((g) => [g.id, g.name] as [string, string])]}
          />
        )}
        <FilterSelect
          label="Project"
          value={filters.project}
          onChange={(v) => setFilter('project', v)}
          options={[[ALL, 'All projects'], ...availableProjects.map((p) => [p.id, p.name] as [string, string])]}
        />
        <FilterSelect
          label="Severity"
          value={filters.sev}
          onChange={(v) => setFilter('sev', v)}
          options={[[ALL, 'All severities'], ...Object.entries(SEVERITY_LABEL)]}
        />
        <FilterSelect
          label="Scope"
          value={filters.scope}
          onChange={(v) => setFilter('scope', v)}
          options={[
            [ALL, 'Prod & dev'],
            ['prod', 'Production only'],
            ['dev', 'Dev only'],
          ]}
        />
        <FilterSelect
          label="SLA"
          value={filters.sla}
          onChange={(v) => setFilter('sla', v)}
          options={[
            [ALL, 'All SLAs'],
            ['overdue', 'SLA overdue'],
            ['soon', 'Overdue or ≤ 5d'],
          ]}
        />
        <FilterSelect
          label="Status"
          value={filters.status}
          onChange={(v) => setFilter('status', v)}
          options={[[ALL, 'All statuses'], ...Object.entries(STATUS_LABEL)]}
        />
      </div>

      <Card className="gap-0 overflow-hidden py-0">
        {loading ? (
          <Empty>Loading vulnerabilities...</Empty>
        ) : totalItems === 0 ? (
          <Empty>No vulnerabilities match these filters.</Empty>
        ) : filters.view === 'flat' ? (
          <Table className="text-[13px]">
            <TableHeader className="bg-subtle">
              <TableRow className="hover:bg-transparent">
                <Th>Severity</Th>
                <Th>Package & fix</Th>
                <Th>Advisory</Th>
                <Th>Project</Th>
                <Th>Risk</Th>
                <Th>SLA</Th>
                {showStatusCol && <Th>Status</Th>}
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedFlat.map((f) => (
                <FlatFindingRow key={f.id} finding={f} from={from} showStatus={showStatusCol} />
              ))}
            </TableBody>
          </Table>
        ) : (
          <Table className="text-[13px]">
            <TableHeader className="bg-subtle">
              <TableRow className="hover:bg-transparent">
                <Th className="w-8" />
                <Th>Severity</Th>
                <Th>Package & target fix</Th>
                <Th>Advisories</Th>
                <Th>Project</Th>
                <Th>Risk</Th>
                <Th>SLA</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedGroups.map((g) => (
                <GroupedPackageRows
                  key={g.key}
                  group={g}
                  expanded={expanded.has(g.key)}
                  onToggle={() => toggleGroup(g.key)}
                  from={from}
                />
              ))}
            </TableBody>
          </Table>
        )}

        {totalItems > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t bg-subtle/40 px-4 py-2.5 text-xs text-muted-foreground">
            <div>
              Showing{' '}
              <span className="font-medium text-foreground">
                {startIdx + 1}–{endIdx}
              </span>{' '}
              of <span className="font-medium text-foreground">{totalItems}</span>{' '}
              {filters.view === 'grouped' ? `packages (${list.length} vulnerabilities)` : 'vulnerabilities'}
            </div>
            <div className="flex items-center gap-2">
              <FilterSelect
                label="Per page"
                value={String(pageSize)}
                onChange={(v) => setFilter('pageSize', v)}
                options={[
                  ['25', '25 / page'],
                  ['50', '50 / page'],
                  ['100', '100 / page'],
                ]}
              />
              <Button
                variant="outline"
                size="sm"
                disabled={currentPage <= 1}
                onClick={() => setFilter('page', String(currentPage - 1))}
              >
                Previous
              </Button>
              <span className="px-1 tabular-nums">
                Page {currentPage} of {totalPages}
              </span>
              <Button
                variant="outline"
                size="sm"
                disabled={currentPage >= totalPages}
                onClick={() => setFilter('page', String(currentPage + 1))}
              >
                Next
              </Button>
            </div>
          </div>
        )}
      </Card>
    </>
  )
}

function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <TableHead
      className={`h-auto px-3 py-2 text-[11px] font-semibold tracking-wide text-muted-foreground uppercase ${className ?? ''}`}
    >
      {children}
    </TableHead>
  )
}

function FlatFindingRow({
  finding: f,
  from,
  showStatus,
}: {
  finding: Finding
  from: BreadcrumbItem[]
  showStatus: boolean
}) {
  const navigate = useNavigate()
  const a = getAdvisory(f.adv)
  const projectName = getProject(f.project).name
  const expiresIn = f.status === 'accepted' && f.expires ? daysUntil(f.expires) : null

  return (
    <TableRow
      onClick={() => navigate(`/vulnerabilities/${f.id}`, { state: { from } })}
      className="cursor-pointer transition-colors hover:bg-hover"
    >
      <TableCell className="px-3 py-2.25 align-middle">
        <SeverityTag sev={a.sev} />
      </TableCell>
      <TableCell className="px-3 py-2.25 align-middle">
        <div className="flex flex-wrap items-center gap-1">
          <Link
            to={`/vulnerabilities/${f.id}`}
            state={{ from }}
            onClick={(e) => e.stopPropagation()}
            className="font-mono text-[12.5px] font-semibold text-foreground hover:text-primary hover:underline"
          >
            {f.pkg}
          </Link>
          <Mono className="text-muted-foreground">
            {f.ver} → {f.fix}
          </Mono>
          {f.dev && <Tag tone="muted">dev</Tag>}
        </div>
        <div className="text-[11.5px] text-muted-foreground">
          {!f.direct && f.via ? `Transitive via ${f.via}` : f.direct ? 'Direct' : 'Transitive'}
        </div>
      </TableCell>
      <TableCell className="max-w-72 px-3 py-2.25 align-middle">
        <div className="font-mono text-[12px] font-medium text-foreground">{f.adv}</div>
        <div className="truncate text-[12px] text-muted-foreground" title={a.title}>
          {a.title}
        </div>
      </TableCell>
      <TableCell className="px-3 py-2.25 align-middle text-[12.5px] whitespace-nowrap text-muted-foreground">
        {projectName}
      </TableCell>
      <TableCell className="px-3 py-2.25 align-middle whitespace-nowrap">
        <Chips>
          <KevTag advisory={a} />
          <span className="text-[12px] tabular-nums text-muted-foreground">EPSS {(a.epss * 100).toFixed(1)}%</span>
        </Chips>
      </TableCell>
      <TableCell className="px-3 py-2.25 align-middle whitespace-nowrap">
        <Chips>
          <SlaTag finding={f} />
          {expiresIn !== null && expiresIn <= 7 && <Tag tone="warn">Expires in {expiresIn}d</Tag>}
        </Chips>
      </TableCell>
      {showStatus && (
        <TableCell className="px-3 py-2.25 align-middle whitespace-nowrap">
          <StatusTag status={f.status} />
        </TableCell>
      )}
    </TableRow>
  )
}

function GroupedPackageRows({
  group: g,
  expanded,
  onToggle,
  from,
}: {
  group: PackageGroup
  expanded: boolean
  onToggle: () => void
  from: BreadcrumbItem[]
}) {
  const navigate = useNavigate()

  return (
    <Fragment>
      <TableRow onClick={onToggle} className="cursor-pointer transition-colors hover:bg-hover">
        <TableCell className="w-8 px-2.5 py-2.5 text-muted-foreground">
          {expanded ? <ChevronDownIcon className="size-4" /> : <ChevronRightIcon className="size-4" />}
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle">
          <SeverityTag sev={g.maxSev} />
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle">
          <div className="flex flex-wrap items-center gap-1">
            <Mono className="font-semibold text-foreground">{g.pkg}</Mono>
            <Mono className="text-muted-foreground">
              {g.ver} → {g.recommendedFix}
            </Mono>
            {g.dev && <Tag tone="muted">dev</Tag>}
          </div>
          <div className="text-[11.5px] text-muted-foreground">
            {!g.direct && g.via ? `Transitive via ${g.via}` : g.direct ? 'Direct' : 'Transitive'}
          </div>
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle">
          <Chips>
            <Tag tone="neutral">
              {g.findings.length} {g.findings.length === 1 ? 'CVE' : 'CVEs'}
            </Tag>
            <span className="font-mono text-[12px] text-muted-foreground">{g.primaryFinding.adv}</span>
          </Chips>
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle text-[12.5px] whitespace-nowrap text-muted-foreground">
          {g.projectName}
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle whitespace-nowrap">
          <Chips>
            {g.hasKev && <KevTag />}
            <span className="text-[12px] tabular-nums text-muted-foreground">EPSS {(g.maxEpss * 100).toFixed(1)}%</span>
          </Chips>
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle whitespace-nowrap">
          <SlaTag finding={g.primaryFinding} />
        </TableCell>
      </TableRow>

      {expanded &&
        g.findings.map((f) => {
          const a = getAdvisory(f.adv)
          return (
            <TableRow
              key={f.id}
              onClick={() => navigate(`/vulnerabilities/${f.id}`, { state: { from } })}
              className="cursor-pointer bg-subtle/40 transition-colors hover:bg-hover"
            >
              <TableCell className="px-2.5 py-2" />
              <TableCell className="px-3 py-2 align-middle">
                <SeverityTag sev={a.sev} compact />
              </TableCell>
              <TableCell colSpan={2} className="px-3 py-2 align-middle">
                <div className="flex flex-wrap items-center gap-2">
                  <Link
                    to={`/vulnerabilities/${f.id}`}
                    state={{ from }}
                    onClick={(e) => e.stopPropagation()}
                    className="font-mono text-[12px] font-semibold text-primary hover:underline"
                  >
                    {f.adv}
                  </Link>
                  <span className="text-[12px] text-muted-foreground">→ {f.fix}</span>
                </div>
                <div className="text-[12px] text-muted-foreground">{a.title}</div>
              </TableCell>
              <TableCell className="px-3 py-2 align-middle">
                {f.status !== 'open' && <StatusTag status={f.status} />}
              </TableCell>
              <TableCell className="px-3 py-2 align-middle whitespace-nowrap">
                <Chips>
                  <KevTag advisory={a} />
                  <span className="text-[12px] tabular-nums text-muted-foreground">EPSS {(a.epss * 100).toFixed(1)}%</span>
                </Chips>
              </TableCell>
              <TableCell className="px-3 py-2 align-middle whitespace-nowrap">
                <SlaTag finding={f} />
              </TableCell>
            </TableRow>
          )
        })}
    </Fragment>
  )
}
