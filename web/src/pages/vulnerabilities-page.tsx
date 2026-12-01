import { Fragment, useState, type ReactNode } from 'react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router'
import {
  BotIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  ClockAlertIcon,
  ExternalLinkIcon,
  FileTextIcon,
  FlameIcon,
  LayersIcon,
  Link2Icon,
  MoreHorizontalIcon,
  OctagonAlertIcon,
  PlusIcon,
  RadarIcon,
  RotateCcwIcon,
  SearchIcon,
  ShieldAlertIcon,
  SparklesIcon,
  TerminalIcon,
} from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Chips, Empty, EmptyState, Mono, Note, PageHeader, Stat, Stats, type BreadcrumbItem } from '@/components/page'
import { NewProjectDialog } from '@/components/new-project-dialog'
import { RemediationAgentDialog, type RemediationAgentTarget } from '@/components/remediation-agent-dialog'
import { Segmented } from '@/components/segmented'
import { TablePagination } from '@/components/table-pagination'
import { KevTag, SeverityTag, SlaTag, StatusTag, Tag } from '@/components/tags'
import { daysUntil } from '@/lib/dates'
import {
  SEVERITY_LABEL,
  STATUS_LABEL,
  byPriority,
  getAdvisory,
  getProject,
  hasRole,
  isMaintainerSomewhere,
  isPriorityFinding,
  slaInfo,
} from '@/lib/domain'
import {
  buildLinearNewIssueUrl,
  buildPackageGroupIssueMarkdown,
  buildPackageGroupIssueTitle,
  buildPackageGroupPrompt,
  buildRepoNewIssueUrl,
  buildUpgradeCommand,
  copyToClipboard,
  formatTicketLabel,
  groupFindingsByAdvisory,
  groupFindingsByPackage,
  type AdvisoryGroup,
  type PackageGroup,
} from '@/lib/remediation'
import { useSession } from '@/providers/session'
import type { Finding } from '@/types/domain'

type ViewMode = 'grouped' | 'advisory' | 'flat'
type FocusMode = 'priority' | 'all'

const DEFAULT_FILTERS = {
  q: '',
  group: ALL,
  project: ALL,
  sev: ALL,
  scope: ALL,
  sla: ALL,
  kev: '0',
  focus: 'priority' as FocusMode,
  status: 'open',
  view: 'grouped' as ViewMode,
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
  if (f.view !== 'grouped' && f.view !== 'advisory' && f.view !== 'flat') f.view = 'grouped'
  if (f.focus !== 'priority' && f.focus !== 'all') f.focus = 'priority'
  if (f.kev !== '0' && f.kev !== '1') f.kev = '0'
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
  if (f.kev === '1' && !a.kev) return false
  if (f.sla === 'overdue' && !(open && sla?.overdue)) return false
  if (f.sla === 'soon' && !(open && (sla?.overdue || sla?.soon))) return false
  if (f.focus === 'priority' && !isPriorityFinding(x)) return false
  if (q && ![x.pkg, x.adv, a.title, p.name, x.via ?? '', x.manifest].some((s) => s.toLowerCase().includes(q))) return false
  return true
}

export function VulnerabilitiesPage() {
  const { me, groups, myFindings, myProjects, loading, apiError } = useSession()
  const [creating, setCreating] = useState(false)
  const { pathname, search } = useLocation()
  const [params, setParams] = useSearchParams()
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set())
  const [agentTarget, setAgentTarget] = useState<RemediationAgentTarget | null>(null)
  const filters = readFilters(params)
  const from: BreadcrumbItem[] = [{ label: 'Vulnerabilities', to: pathname + search }]

  const patchFilters = (updates: Partial<Filters>) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        for (const [k, value] of Object.entries(updates) as [keyof Filters, string][]) {
          if (value === DEFAULT_FILTERS[k]) next.delete(k)
          else next.set(k, value)
        }
        if ('group' in updates) next.delete('project')
        if (!('page' in updates)) next.delete('page')
        return next
      },
      { replace: true },
    )

  const setFilter = (key: keyof Filters, value: string) => {
    const updates: Partial<Filters> = { [key]: value }
    // Explicit filters that can target non-priority findings automatically expand focus to all
    if (key === 'status' && value !== 'open') {
      updates.focus = 'all'
    } else if (key === 'scope' && value === 'dev') {
      updates.focus = 'all'
    } else if (key === 'sev' && value !== ALL && value !== 'critical' && value !== 'high') {
      updates.focus = 'all'
    } else if (key === 'sla' && value !== ALL) {
      updates.focus = 'all'
    }
    patchFilters(updates)
  }

  const open = myFindings.filter((f) => f.status === 'open')
  const priority = open.filter(isPriorityFinding).length
  const kev = open.filter((f) => getAdvisory(f.adv).kev).length
  const overdue = open.filter((f) => slaInfo(f)?.overdue).length
  const critical = open.filter((f) => getAdvisory(f.adv).sev === 'critical').length
  const myGroups = groups.filter((g) => myProjects.some((p) => p.group === g.id))
  const availableProjects = myProjects
    .filter((p) => filters.group === ALL || p.group === filters.group)
    .sort((a, b) => a.name.localeCompare(b.name))

  const q = filters.q.trim().toLowerCase()
  const list = myFindings.filter((x) => matches(x, filters, q)).sort(byPriority)
  const packageGroups = filters.view === 'grouped' ? groupFindingsByPackage(list) : []
  const advisoryGroups = filters.view === 'advisory' ? groupFindingsByAdvisory(list) : []

  const pageSize = Math.max(10, Number.parseInt(filters.pageSize, 10) || 25)
  const totalItems =
    filters.view === 'grouped'
      ? packageGroups.length
      : filters.view === 'advisory'
        ? advisoryGroups.length
        : list.length
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize))
  const currentPage = Math.min(Math.max(1, Number.parseInt(filters.page, 10) || 1), totalPages)
  const startIdx = (currentPage - 1) * pageSize
  const endIdx = Math.min(startIdx + pageSize, totalItems)

  const pagedFlat = filters.view === 'flat' ? list.slice(startIdx, endIdx) : []
  const pagedGroups = filters.view === 'grouped' ? packageGroups.slice(startIdx, endIdx) : []
  const pagedAdvisories = filters.view === 'advisory' ? advisoryGroups.slice(startIdx, endIdx) : []
  const showStatusCol = filters.status !== 'open'

  const baseOpenClean =
    filters.status === 'open' &&
    filters.kev === '0' &&
    filters.sev === ALL &&
    filters.sla === ALL &&
    filters.scope === ALL
  const isPriorityCardActive = baseOpenClean && filters.focus === 'priority'
  const isAllOpenCardActive = baseOpenClean && filters.focus === 'all'
  const isKevCardActive = filters.kev === '1'
  const isOverdueCardActive = filters.sla === 'overdue'
  const isCriticalCardActive = filters.sev === 'critical'

  const hasCustomFilters =
    filters.q !== '' ||
    filters.group !== ALL ||
    filters.project !== ALL ||
    filters.sev !== ALL ||
    filters.scope !== ALL ||
    filters.sla !== ALL ||
    filters.kev !== '0' ||
    filters.status !== 'open' ||
    filters.focus !== 'priority'

  const toggleGroup = (key: string) => {
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  const noProjects = !loading && myProjects.length === 0
  const awaitingInventory = !loading && myProjects.length > 0 && myProjects.every((p) => !p.inventory)

  const itemLabel =
    filters.view === 'grouped'
      ? `packages (${list.length} ${list.length === 1 ? 'vulnerability' : 'vulnerabilities'})`
      : filters.view === 'advisory'
        ? `advisories (${list.length} ${list.length === 1 ? 'finding' : 'findings'})`
        : totalItems === 1
          ? 'vulnerability'
          : 'vulnerabilities'

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        sub="Cross-project view focused on actionable risk first (CISA KEV, overdue SLA, and production Critical/High)."
        actions={
          !noProjects && (
            <Segmented
              value={filters.view}
              onChange={(v) => setFilter('view', v)}
              options={[
                ['grouped', 'By package'],
                ['advisory', 'By advisory'],
                ['flat', 'List'],
              ]}
            />
          )
        }
      />
      <NewProjectDialog open={creating} onOpenChange={setCreating} />
      {apiError && (
        <Note tone="warn" className="mb-4">
          Unable to connect to the API ({apiError}). Make sure the backend is running at{' '}
          <code className="font-mono">http://localhost:3001</code>.
        </Note>
      )}
      {noProjects ? (
        <Card className="py-0">
          <GettingStarted canCreate={isMaintainerSomewhere(me)} onCreate={() => setCreating(true)} />
        </Card>
      ) : (
        <>
          {awaitingInventory && (
            <Note>
              Waiting for the first dependency inventory. Vulnerabilities appear here once a project sends its dependencies.{' '}
              <Link
                to={myProjects.length === 1 ? `/projects/${myProjects[0].id}/settings` : '/projects'}
                className="font-medium text-primary hover:underline"
              >
                {myProjects.length === 1 ? 'Connect the project' : 'Go to projects'}
              </Link>
            </Note>
          )}
          <Stats>
            <Stat
              value={priority}
              label="Needs attention"
              icon={<ShieldAlertIcon />}
              tone={priority ? 'warn' : 'ok'}
              active={isPriorityCardActive}
              onClick={() =>
                patchFilters({
                  focus: 'priority',
                  status: 'open',
                  kev: '0',
                  sev: ALL,
                  sla: ALL,
                  scope: ALL,
                })
              }
            />
            <Stat
              value={kev}
              label="In CISA KEV"
              icon={<FlameIcon />}
              tone={kev ? 'danger' : 'default'}
              active={isKevCardActive}
              onClick={() =>
                isKevCardActive
                  ? patchFilters({ kev: '0', focus: 'priority', status: 'open' })
                  : patchFilters({ kev: '1', focus: 'all', status: 'open', sev: ALL, sla: ALL })
              }
            />
            <Stat
              value={overdue}
              label="SLA overdue"
              icon={<ClockAlertIcon />}
              tone={overdue ? 'danger' : 'default'}
              active={isOverdueCardActive}
              onClick={() =>
                isOverdueCardActive
                  ? patchFilters({ sla: ALL, focus: 'priority', status: 'open' })
                  : patchFilters({ sla: 'overdue', focus: 'all', status: 'open', kev: '0', sev: ALL })
              }
            />
            <Stat
              value={critical}
              label="Critical"
              icon={<OctagonAlertIcon />}
              tone={critical ? 'danger' : 'default'}
              active={isCriticalCardActive}
              onClick={() =>
                isCriticalCardActive
                  ? patchFilters({ sev: ALL, focus: 'priority', status: 'open' })
                  : patchFilters({ sev: 'critical', focus: 'all', status: 'open', kev: '0', sla: ALL })
              }
            />
            <Stat
              value={open.length}
              label="All open"
              icon={<LayersIcon />}
              tone={open.length ? 'info' : 'default'}
              active={isAllOpenCardActive}
              onClick={() =>
                patchFilters({
                  focus: 'all',
                  status: 'open',
                  kev: '0',
                  sev: ALL,
                  sla: ALL,
                  scope: ALL,
                })
              }
            />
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
            {hasCustomFilters && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() =>
                  patchFilters({
                    q: '',
                    group: ALL,
                    project: ALL,
                    sev: ALL,
                    scope: ALL,
                    sla: ALL,
                    kev: '0',
                    focus: 'priority',
                    status: 'open',
                  })
                }
                className="text-muted-foreground hover:text-foreground"
              >
                <RotateCcwIcon data-icon="inline-start" />
                Reset
              </Button>
            )}
          </div>

          <Card className="gap-0 overflow-hidden py-0">
            {loading ? (
              <Empty>Loading vulnerabilities...</Empty>
            ) : totalItems === 0 ? (
              awaitingInventory ? (
                <Empty>No inventory received yet.</Empty>
              ) : isPriorityCardActive && !q && filters.group === ALL && filters.project === ALL && open.length > 0 ? (
                <Empty>
                  <div className="flex flex-col items-center gap-2.5">
                    <span>
                      No urgent vulnerabilities right now. There {open.length === 1 ? 'is' : 'are'}{' '}
                      <strong className="font-semibold text-foreground">{open.length}</strong> lower-priority open{' '}
                      {open.length === 1 ? 'finding' : 'findings'}.
                    </span>
                    <Button type="button" variant="outline" size="sm" onClick={() => patchFilters({ focus: 'all' })}>
                      Show all open ({open.length})
                    </Button>
                  </div>
                </Empty>
              ) : (
                <Empty>No vulnerabilities match these filters.</Empty>
              )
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
            ) : filters.view === 'advisory' ? (
              <Table className="text-[13px]">
                <TableHeader className="bg-subtle">
                  <TableRow className="hover:bg-transparent">
                    <Th className="w-8" />
                    <Th>Severity</Th>
                    <Th>Advisory</Th>
                    <Th>Affected projects</Th>
                    <Th>Packages</Th>
                    <Th>Risk</Th>
                    <Th>SLA</Th>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {pagedAdvisories.map((g) => (
                    <GroupedAdvisoryRows
                      key={g.adv}
                      group={g}
                      expanded={expanded.has(`adv::${g.adv}`)}
                      onToggle={() => toggleGroup(`adv::${g.adv}`)}
                      from={from}
                    />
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
                    <Th className="text-right">Actions</Th>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {pagedGroups.map((g) => (
                    <GroupedPackageRows
                      key={g.key}
                      group={g}
                      expanded={expanded.has(g.key)}
                      onToggle={() => toggleGroup(g.key)}
                      onTriggerAgent={setAgentTarget}
                      from={from}
                    />
                  ))}
                </TableBody>
              </Table>
            )}

            <TablePagination
              page={currentPage}
              totalPages={totalPages}
              pageSize={pageSize}
              totalItems={totalItems}
              startIdx={startIdx}
              endIdx={endIdx}
              itemLabel={itemLabel}
              onPageChange={(next) => setFilter('page', String(next))}
              onPageSizeChange={(next) => setFilter('pageSize', String(next))}
            />
          </Card>
        </>
      )}

      <RemediationAgentDialog target={agentTarget} onClose={() => setAgentTarget(null)} />
    </>
  )
}

const ONBOARDING_STEPS = [
  { title: 'Add a project', body: 'One per repository you want to monitor.' },
  { title: 'Send its dependencies', body: 'From your CI with a project token, or let Warden pull the repository.' },
  { title: 'Fix what matters first', body: 'Findings are ranked by active exploitation, EPSS and severity, and re-checked every cycle.' },
]

function GettingStarted({ canCreate, onCreate }: { canCreate: boolean; onCreate: () => void }) {
  return (
    <EmptyState
      icon={<RadarIcon />}
      title="Start monitoring your dependencies"
      action={
        canCreate && (
          <Button size="lg" onClick={onCreate}>
            <PlusIcon data-icon="inline-start" />
            Add your first project
          </Button>
        )
      }
    >
      <p className="mx-auto max-w-md">
        Warden watches the open-source packages your projects depend on and flags the ones with known vulnerabilities.
        {!canCreate && " You don't have access to any project yet. Ask a maintainer or admin to add you to one."}
      </p>
      <ol className="mt-5 grid gap-2.5 text-left sm:grid-cols-3">
        {ONBOARDING_STEPS.map((step, i) => (
          <li key={step.title} className="rounded-lg border bg-subtle/50 px-3 py-2.5">
            <div className="mb-1.5 flex size-5 items-center justify-center rounded-full bg-brand-soft text-[11px] font-semibold text-primary">
              {i + 1}
            </div>
            <div className="text-[12.5px] font-semibold text-foreground">{step.title}</div>
            <div className="text-[12px] leading-snug">{step.body}</div>
          </li>
        ))}
      </ol>
    </EmptyState>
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
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="font-mono text-[12px] font-medium text-foreground">{f.adv}</span>
          {f.ticket && (
            <a
              href={f.ticket}
              target="_blank"
              rel="noreferrer"
              title={f.ticket}
              onClick={(e) => e.stopPropagation()}
              className="inline-flex items-center gap-0.5 rounded bg-subtle px-1.5 py-px font-mono text-[11px] text-primary hover:underline"
            >
              <Link2Icon className="size-2.5" />
              {formatTicketLabel(f.ticket)}
            </a>
          )}
        </div>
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
  onTriggerAgent,
  from,
}: {
  group: PackageGroup
  expanded: boolean
  onToggle: () => void
  onTriggerAgent: (target: RemediationAgentTarget) => void
  from: BreadcrumbItem[]
}) {
  const navigate = useNavigate()
  const { me } = useSession()
  const project = getProject(g.projectId)
  const openFinding = g.findings.find((f) => f.status === 'open')
  const canFixWithAgent = Boolean(openFinding && hasRole(me, project, 'maintainer'))
  const openAgentDialog = () => {
    if (!openFinding) return
    onTriggerAgent({
      project,
      scopeType: 'package',
      findingId: openFinding.id,
      packageName: g.pkg,
      version: g.ver,
      targetFix: g.recommendedFix,
      advisoryLabel: `${g.findings.length} ${g.findings.length === 1 ? 'CVE' : 'CVEs'} (${g.primaryFinding.adv})`,
    })
  }
  const upgradeCmd = buildUpgradeCommand({
    eco: g.eco,
    pkg: g.pkg,
    fix: g.recommendedFix,
    direct: g.direct,
    dev: g.dev,
    manifest: g.manifest,
  })
  const issueTitle = buildPackageGroupIssueTitle(g, project)
  const issueMarkdown = buildPackageGroupIssueMarkdown(g, project)
  const linearUrl = buildLinearNewIssueUrl(issueTitle, issueMarkdown)
  const repoIssue = buildRepoNewIssueUrl(project.repoRef, issueTitle, issueMarkdown)

  const handleCopyPrompt = async () => {
    await copyToClipboard(buildPackageGroupPrompt(g, project))
    toast.success(`Fix prompt copied for ${g.pkg} (${g.findings.length} ${g.findings.length === 1 ? 'CVE' : 'CVEs'})`)
  }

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
        <TableCell className="px-3 py-2.5 text-right align-middle whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
          <div className="inline-flex items-center gap-1">
            {canFixWithAgent && (
              <Button
                size="sm"
                onClick={openAgentDialog}
                title={`Run coding agent to fix ${g.pkg} and open a PR`}
              >
                <BotIcon data-icon="inline-start" />
                Fix
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              onClick={() => void handleCopyPrompt()}
              title={`Copy agent fix prompt for ${g.pkg}`}
            >
              <SparklesIcon data-icon="inline-start" />
              Prompt
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="ghost" size="icon-sm" aria-label={`More actions for ${g.pkg}`}>
                  <MoreHorizontalIcon className="size-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                {canFixWithAgent && (
                  <DropdownMenuItem onSelect={openAgentDialog}>
                    <BotIcon />
                    Fix with coding agent (PR)
                  </DropdownMenuItem>
                )}
                <DropdownMenuItem onSelect={() => void handleCopyPrompt()}>
                  <SparklesIcon />
                  Copy agent fix prompt
                </DropdownMenuItem>
                {upgradeCmd && (
                  <DropdownMenuItem
                    onSelect={async () => {
                      await copyToClipboard(upgradeCmd)
                      toast.success('Upgrade command copied')
                    }}
                  >
                    <TerminalIcon />
                    Copy upgrade command
                  </DropdownMenuItem>
                )}
                <DropdownMenuSeparator />
                <DropdownMenuItem asChild>
                  <a href={linearUrl} target="_blank" rel="noreferrer">
                    <ExternalLinkIcon />
                    Create issue in Linear
                  </a>
                </DropdownMenuItem>
                {repoIssue && (
                  <DropdownMenuItem asChild>
                    <a href={repoIssue.url} target="_blank" rel="noreferrer">
                      <ExternalLinkIcon />
                      {repoIssue.label}
                    </a>
                  </DropdownMenuItem>
                )}
                <DropdownMenuItem
                  onSelect={async () => {
                    await copyToClipboard(`# ${issueTitle}\n\n${issueMarkdown}`)
                    toast.success('Issue Markdown copied')
                  }}
                >
                  <FileTextIcon />
                  Copy issue Markdown
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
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
                  {f.ticket && (
                    <a
                      href={f.ticket}
                      target="_blank"
                      rel="noreferrer"
                      title={f.ticket}
                      onClick={(e) => e.stopPropagation()}
                      className="inline-flex items-center gap-0.5 rounded bg-subtle px-1.5 py-px font-mono text-[11px] text-primary hover:underline"
                    >
                      <Link2Icon className="size-2.5" />
                      {formatTicketLabel(f.ticket)}
                    </a>
                  )}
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
              <TableCell className="px-3 py-2" />
            </TableRow>
          )
        })}
    </Fragment>
  )
}

function GroupedAdvisoryRows({
  group: g,
  expanded,
  onToggle,
  from,
}: {
  group: AdvisoryGroup
  expanded: boolean
  onToggle: () => void
  from: BreadcrumbItem[]
}) {
  const navigate = useNavigate()
  const a = g.advisory
  const shownProjects = g.projectNames.slice(0, 2)
  const extraProjects = g.projectNames.length - shownProjects.length
  const shownPackages = g.packages.slice(0, 2)
  const extraPackages = g.packages.length - shownPackages.length

  return (
    <Fragment>
      <TableRow onClick={onToggle} className="cursor-pointer transition-colors hover:bg-hover">
        <TableCell className="w-8 px-2.5 py-2.5 text-muted-foreground">
          {expanded ? <ChevronDownIcon className="size-4" /> : <ChevronRightIcon className="size-4" />}
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle">
          <SeverityTag sev={a.sev} />
        </TableCell>
        <TableCell className="max-w-80 px-3 py-2.5 align-middle">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-mono text-[12.5px] font-semibold text-foreground">{g.adv}</span>
            {!g.hasProd && <Tag tone="muted">dev</Tag>}
          </div>
          <div className="truncate text-[12px] text-muted-foreground" title={a.title}>
            {a.title}
          </div>
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle">
          <div className="flex flex-wrap items-center gap-1.5">
            <Tag tone="neutral">
              {g.projectIds.length} {g.projectIds.length === 1 ? 'project' : 'projects'}
            </Tag>
            <span className="text-[12px] text-muted-foreground">
              {shownProjects.join(', ')}
              {extraProjects > 0 ? ` +${extraProjects}` : ''}
            </span>
          </div>
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle">
          <Mono className="text-foreground">
            {shownPackages.join(', ')}
            {extraPackages > 0 ? ` +${extraPackages}` : ''}
          </Mono>
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle whitespace-nowrap">
          <Chips>
            <KevTag advisory={a} />
            <span className="text-[12px] tabular-nums text-muted-foreground">EPSS {(a.epss * 100).toFixed(1)}%</span>
          </Chips>
        </TableCell>
        <TableCell className="px-3 py-2.5 align-middle whitespace-nowrap">
          <SlaTag finding={g.primaryFinding} />
        </TableCell>
      </TableRow>

      {expanded &&
        g.findings.map((f) => {
          const project = getProject(f.project)
          return (
            <TableRow
              key={f.id}
              onClick={() => navigate(`/vulnerabilities/${f.id}`, { state: { from } })}
              className="cursor-pointer bg-subtle/40 transition-colors hover:bg-hover"
            >
              <TableCell className="px-2.5 py-2" />
              <TableCell className="px-3 py-2 align-middle">
                {f.status !== 'open' && <StatusTag status={f.status} />}
              </TableCell>
              <TableCell className="px-3 py-2 align-middle">
                <Link
                  to={`/projects/${project.id}/vulnerabilities`}
                  onClick={(e) => e.stopPropagation()}
                  className="font-medium text-primary hover:underline"
                >
                  {project.name}
                </Link>
              </TableCell>
              <TableCell colSpan={2} className="px-3 py-2 align-middle">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Mono className="font-semibold text-foreground">{f.pkg}</Mono>
                  <Mono className="text-muted-foreground">
                    {f.ver} → {f.fix}
                  </Mono>
                  {f.dev && <Tag tone="muted">dev</Tag>}
                  {f.ticket && (
                    <a
                      href={f.ticket}
                      target="_blank"
                      rel="noreferrer"
                      title={f.ticket}
                      onClick={(e) => e.stopPropagation()}
                      className="inline-flex items-center gap-0.5 rounded bg-subtle px-1.5 py-px font-mono text-[11px] text-primary hover:underline"
                    >
                      <Link2Icon className="size-2.5" />
                      {formatTicketLabel(f.ticket)}
                    </a>
                  )}
                </div>
                <div className="text-[11.5px] text-muted-foreground">
                  {!f.direct && f.via ? `Transitive via ${f.via}` : f.direct ? 'Direct' : 'Transitive'} · {f.manifest}
                </div>
              </TableCell>
              <TableCell className="px-3 py-2 align-middle whitespace-nowrap" />
              <TableCell className="px-3 py-2 align-middle whitespace-nowrap">
                <SlaTag finding={f} />
              </TableCell>
            </TableRow>
          )
        })}
    </Fragment>
  )
}
