import { useState, type ReactNode } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { BotIcon, FolderPlusIcon, GitCommitHorizontalIcon, PlusIcon, RefreshCwIcon, SearchIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Chips, Empty, EmptyState, Mono, Note, PageHeader } from '@/components/page'
import { NewProjectDialog } from '@/components/new-project-dialog'
import { RemediationAgentDialog, type RemediationAgentTarget } from '@/components/remediation-agent-dialog'
import { TablePagination } from '@/components/table-pagination'
import { KevTag, SeverityTag, Tag } from '@/components/tags'
import { collectProjectApi } from '@/lib/api'
import { formatDateTime, relativeTime } from '@/lib/dates'
import {
  SEVERITY_LABEL,
  getAdvisory,
  getGroup,
  hasEmptyInventory,
  hasRole,
  isMaintainerSomewhere,
  isOverdue,
  isStale,
} from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Finding, Project, Severity } from '@/types/domain'

const DEFAULT_PAGE_SIZE = 25
const COLLECT_CONCURRENCY = 3

interface ProjectRiskSummary {
  open: number
  packages: Set<string>
  kev: number
  overdue: number
  bySev: Record<Severity, number>
}

function buildProjectRiskMap(findings: Finding[]): Map<string, ProjectRiskSummary> {
  const map = new Map<string, ProjectRiskSummary>()
  for (const f of findings) {
    if (f.status !== 'open') continue
    let entry = map.get(f.project)
    if (!entry) {
      entry = {
        open: 0,
        packages: new Set(),
        kev: 0,
        overdue: 0,
        bySev: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
      }
      map.set(f.project, entry)
    }
    const adv = getAdvisory(f.adv)
    entry.open += 1
    entry.packages.add(`${f.pkg}::${f.ver}`)
    if (adv.kev) entry.kev += 1
    if (isOverdue(f)) entry.overdue += 1
    entry.bySev[adv.sev] += 1
  }
  return map
}

const EMPTY_RISK: ProjectRiskSummary = {
  open: 0,
  packages: new Set(),
  kev: 0,
  overdue: 0,
  bySev: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
}

function byProjectRisk(a: Project, b: Project, riskMap: Map<string, ProjectRiskSummary>): number {
  const ra = riskMap.get(a.id) ?? EMPTY_RISK
  const rb = riskMap.get(b.id) ?? EMPTY_RISK
  return (
    rb.kev - ra.kev ||
    rb.overdue - ra.overdue ||
    rb.bySev.critical - ra.bySev.critical ||
    rb.bySev.high - ra.bySev.high ||
    rb.bySev.medium - ra.bySev.medium ||
    rb.open - ra.open ||
    a.name.localeCompare(b.name)
  )
}

export function ProjectsPage() {
  const { me, groups, projects, myProjects, findings, loading, apiError, refresh } = useSession()
  const [creating, setCreating] = useState(false)
  const [agentTarget, setAgentTarget] = useState<RemediationAgentTarget | null>(null)
  const [collectingIds, setCollectingIds] = useState<Set<string>>(() => new Set())
  const [bulkProgress, setBulkProgress] = useState<{ done: number; total: number } | null>(null)
  const [params, setParams] = useSearchParams()
  const search = params.get('q') ?? ''
  const groupFilter = params.get('group') ?? ALL
  const pageSize = Math.max(10, Number.parseInt(params.get('pageSize') ?? '', 10) || DEFAULT_PAGE_SIZE)
  const requestedPage = Number.parseInt(params.get('page') ?? '', 10) || 1
  const canCreate = isMaintainerSomewhere(me)

  const setParam = (key: 'q' | 'group' | 'page' | 'pageSize', value: string, defaultVal: string) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (value === defaultVal) next.delete(key)
        else next.set(key, value)
        if (key !== 'page') next.delete('page')
        return next
      },
      { replace: true },
    )

  const visibleGroups = groups.filter((g) => myProjects.some((p) => p.group === g.id))
  const riskMap = buildProjectRiskMap(findings)

  const q = search.trim().toLowerCase()
  const filteredProjects = myProjects
    .filter((p) => {
      if (groupFilter !== ALL && p.group !== groupFilter) return false
      if (q) {
        const hay = `${p.name} ${p.repoRef ?? ''} ${(p.ecosystems ?? []).join(' ')} ${getGroup(p.group).name}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
    .sort((a, b) => byProjectRisk(a, b, riskMap))

  const totalItems = filteredProjects.length
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize))
  const currentPage = Math.min(Math.max(1, requestedPage), totalPages)
  const startIdx = (currentPage - 1) * pageSize
  const endIdx = Math.min(startIdx + pageSize, totalItems)
  const pagedProjects = filteredProjects.slice(startIdx, endIdx)
  const hasQuickActions = pagedProjects.some(
    (p) => hasRole(me, p, 'maintainer') && (p.mode === 'pull' || (riskMap.get(p.id)?.open ?? 0) > 0),
  )
  const hasAnyCollectible = myProjects.some((p) => p.mode === 'pull' && hasRole(me, p, 'maintainer'))
  const collectibleProjects = filteredProjects.filter((p) => p.mode === 'pull' && hasRole(me, p, 'maintainer'))
  const isFiltered = Boolean(q) || groupFilter !== ALL
  const collectingAll = bulkProgress !== null

  const setProjectCollecting = (id: string, active: boolean) => {
    setCollectingIds((prev) => {
      const next = new Set(prev)
      if (active) next.add(id)
      else next.delete(id)
      return next
    })
  }

  const handleCollectProject = async (p: Project) => {
    if (collectingIds.has(p.id)) return
    setProjectCollecting(p.id, true)
    try {
      const res = await collectProjectApi(p.id)
      if (res.deduplicated) {
        toast.success(`${p.name}: inventory unchanged (${res.commitSha.slice(0, 7)})`)
      } else {
        toast.success(
          `${p.name}: ${res.componentsCount} components, ${res.evaluation.findingsOpened} opened, ${res.evaluation.findingsResolved} resolved`,
        )
      }
      await refresh()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to collect ${p.name}`)
      await refresh()
    } finally {
      setProjectCollecting(p.id, false)
    }
  }

  const handleCollectAll = async () => {
    if (collectingAll) return
    const targets = collectibleProjects.filter((p) => !collectingIds.has(p.id))
    if (targets.length === 0) return

    setBulkProgress({ done: 0, total: targets.length })
    let nextIndex = 0
    let updated = 0
    let unchanged = 0
    const failed: Array<{ name: string; message: string }> = []

    const worker = async () => {
      while (true) {
        const idx = nextIndex++
        if (idx >= targets.length) return
        const proj = targets[idx]
        setProjectCollecting(proj.id, true)
        try {
          const res = await collectProjectApi(proj.id)
          if (res.deduplicated) unchanged += 1
          else updated += 1
        } catch (err) {
          failed.push({
            name: proj.name,
            message: err instanceof Error ? err.message : 'Collection failed',
          })
        } finally {
          setProjectCollecting(proj.id, false)
          setBulkProgress((prev) => (prev ? { ...prev, done: prev.done + 1 } : null))
        }
      }
    }

    try {
      const workerCount = Math.min(COLLECT_CONCURRENCY, targets.length)
      await Promise.all(Array.from({ length: workerCount }, () => worker()))
      await refresh()

      const succeeded = updated + unchanged
      if (failed.length === 0) {
        const details: string[] = []
        if (updated > 0) details.push(`${updated} updated`)
        if (unchanged > 0) details.push(`${unchanged} unchanged`)
        const label = targets.length === 1 ? '1 project' : `${targets.length} projects`
        toast.success(`Collected ${label}${details.length ? ` (${details.join(', ')})` : ''}`)
      } else if (succeeded > 0) {
        const failedNames = failed.slice(0, 3).map((f) => f.name).join(', ')
        const extra = failed.length > 3 ? ` +${failed.length - 3} more` : ''
        toast.warning(`Collected ${succeeded} of ${targets.length} projects (${failed.length} failed: ${failedNames}${extra})`)
      } else if (failed.length === 1) {
        toast.error(`${failed[0].name}: ${failed[0].message}`)
      } else {
        toast.error(`Failed to collect all ${failed.length} projects`)
      }
    } finally {
      setBulkProgress(null)
    }
  }

  const countText =
    loading || projects.length === 0
      ? ''
      : myProjects.length === projects.length
        ? ` ${projects.length} ${projects.length === 1 ? 'project' : 'projects'}.`
        : ` You have access to ${myProjects.length} of the ${projects.length} projects in the organization.`

  return (
    <>
      <PageHeader
        title="Projects"
        sub={`Each project monitors the dependencies of one repository for known vulnerabilities.${countText}`}
        actions={
          (hasAnyCollectible || canCreate) && (
            <>
              {hasAnyCollectible && (
                <Button
                  type="button"
                  variant="outline"
                  size="lg"
                  disabled={collectingAll || collectibleProjects.length === 0}
                  title={
                    collectibleProjects.length === 0
                      ? 'No pull projects match the current filters'
                      : `Collect all ${collectibleProjects.length} pull ${collectibleProjects.length === 1 ? 'project' : 'projects'} in this list`
                  }
                  onClick={() => void handleCollectAll()}
                >
                  {collectingAll ? (
                    <Spinner data-icon="inline-start" />
                  ) : (
                    <RefreshCwIcon data-icon="inline-start" />
                  )}
                  {bulkProgress
                    ? `Collecting ${bulkProgress.done}/${bulkProgress.total}...`
                    : isFiltered
                      ? `Collect (${collectibleProjects.length})`
                      : 'Collect all'}
                </Button>
              )}
              {canCreate && (
                <Button size="lg" onClick={() => setCreating(true)}>
                  <PlusIcon data-icon="inline-start" />
                  New project
                </Button>
              )}
            </>
          )
        }
      />
      <NewProjectDialog open={creating} onOpenChange={setCreating} />

      {apiError && (
        <Note tone="warn" className="mb-4">
          Unable to connect to the API ({apiError}).
        </Note>
      )}

      {myProjects.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <div className="relative min-w-47.5 flex-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              type="search"
              aria-label="Search project"
              placeholder="Search by name, repository, or ecosystem"
              value={search}
              onChange={(e) => setParam('q', e.target.value, '')}
              className="pl-8"
            />
          </div>
          {visibleGroups.length > 1 && (
            <FilterSelect
              label="Client"
              value={groupFilter}
              onChange={(v) => setParam('group', v, ALL)}
              options={[[ALL, 'All clients'], ...visibleGroups.map((g) => [g.id, g.name] as [string, string])]}
            />
          )}
        </div>
      )}

      <Card className="gap-0 overflow-hidden py-0">
        {loading ? (
          <Empty>Loading projects...</Empty>
        ) : myProjects.length === 0 ? (
          <EmptyState
            icon={<FolderPlusIcon />}
            title="No projects yet"
            action={
              canCreate && (
                <Button onClick={() => setCreating(true)}>
                  <PlusIcon data-icon="inline-start" />
                  Add your first project
                </Button>
              )
            }
          >
            {canCreate
              ? 'Add one project per repository you want to monitor. Warden lists its dependencies and flags the ones with known vulnerabilities.'
              : "You don't have access to any project yet. Ask a maintainer or admin to add you to one."}
          </EmptyState>
        ) : filteredProjects.length === 0 ? (
          <Empty>No projects match these filters.</Empty>
        ) : (
          <Table className="text-[13px]">
            <TableHeader className="bg-subtle">
              <TableRow className="hover:bg-transparent">
                <Th>Project</Th>
                <Th>Client</Th>
                <Th>Ecosystem</Th>
                <Th>Collection</Th>
                <Th>Vulnerabilities</Th>
                <Th>Inventory</Th>
                {hasQuickActions && <Th className="w-px" />}
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedProjects.map((p) => (
                <ProjectTableRow
                  key={p.id}
                  project={p}
                  risk={riskMap.get(p.id) ?? EMPTY_RISK}
                  showActionCol={hasQuickActions}
                  collecting={collectingIds.has(p.id)}
                  onCollect={handleCollectProject}
                  onTriggerAgent={setAgentTarget}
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
          itemLabel={totalItems === 1 ? 'project' : 'projects'}
          onPageChange={(next) => setParam('page', String(next), '1')}
          onPageSizeChange={(next) => setParam('pageSize', String(next), String(DEFAULT_PAGE_SIZE))}
        />
      </Card>

      <RemediationAgentDialog target={agentTarget} onClose={() => setAgentTarget(null)} />
    </>
  )
}

function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <TableHead
      className={`h-auto px-3.5 py-2.5 text-[11.5px] font-semibold tracking-wide text-muted-foreground uppercase ${className ?? ''}`}
    >
      {children}
    </TableHead>
  )
}

function shortRepoRef(repoRef: string): string {
  return repoRef
    .replace(/^https?:\/\//, '')
    .replace(/^github\.com\//, '')
    .replace(/\.git$/, '')
}

const VISIBLE_ECOSYSTEMS = 2

function EcosystemTags({ ecosystems }: { ecosystems: string[] }) {
  if (!ecosystems.length) return <span className="text-muted-foreground">—</span>
  const hidden = ecosystems.slice(VISIBLE_ECOSYSTEMS)
  return (
    <Chips>
      {ecosystems.slice(0, VISIBLE_ECOSYSTEMS).map((eco) => (
        <Tag key={eco} tone="muted">
          {eco}
        </Tag>
      ))}
      {hidden.length > 0 && (
        <Tag tone="muted" title={hidden.join(', ')}>
          +{hidden.length}
        </Tag>
      )}
    </Chips>
  )
}

function ProjectTableRow({
  project: p,
  risk,
  showActionCol,
  collecting,
  onCollect,
  onTriggerAgent,
}: {
  project: Project
  risk: ProjectRiskSummary
  showActionCol: boolean
  collecting: boolean
  onCollect: (project: Project) => Promise<void>
  onTriggerAgent: (target: RemediationAgentTarget) => void
}) {
  const { me } = useSession()
  const navigate = useNavigate()
  const isMaintainer = hasRole(me, p, 'maintainer')
  const canCollect = p.mode === 'pull' && isMaintainer
  const canFixWithAgent = isMaintainer && risk.open > 0
  const hasPullError = p.mode === 'pull' && Boolean(p.lastPullError)
  const pullErrorTitle = p.lastPullError
    ? p.lastPullAttemptAt
      ? `Last pull failed (${formatDateTime(p.lastPullAttemptAt)}): ${p.lastPullError}`
      : `Last pull failed: ${p.lastPullError}`
    : undefined
  const counts = (Object.keys(SEVERITY_LABEL) as Severity[])
    .map((sev) => [sev, risk.bySev[sev]] as const)
    .filter(([, n]) => n > 0)

  return (
    <TableRow
      onClick={() => navigate(`/projects/${p.id}`)}
      className="cursor-pointer transition-colors hover:bg-hover"
    >
      <TableCell className="px-3.5 py-3">
        <div className="max-w-60">
          <Link
            to={`/projects/${p.id}`}
            onClick={(e) => e.stopPropagation()}
            title={p.name}
            className="block truncate font-semibold text-foreground hover:text-primary hover:underline"
          >
            {p.name}
          </Link>
          {p.repoRef && (
            <div className="mt-0.5 truncate font-mono text-[11.5px] text-muted-foreground" title={p.repoRef}>
              {shortRepoRef(p.repoRef)}
            </div>
          )}
        </div>
      </TableCell>
      <TableCell className="px-3.5 py-3 text-muted-foreground">
        <div className="max-w-40 truncate" title={getGroup(p.group).name}>
          {getGroup(p.group).name}
        </div>
      </TableCell>
      <TableCell className="px-3.5 py-3">
        <EcosystemTags ecosystems={p.ecosystems ?? []} />
        {p.componentsCount ? (
          <div className="mt-1 text-[11.5px] text-muted-foreground tabular-nums">
            {p.componentsCount} {p.componentsCount === 1 ? 'component' : 'components'}
          </div>
        ) : null}
      </TableCell>
      <TableCell className="px-3.5 py-3">
        <div className="font-medium">{p.mode === 'push' ? 'Push (CI)' : 'Pull'}</div>
        <div className="text-[11.5px] text-muted-foreground">every {p.interval}h</div>
      </TableCell>
      <TableCell className="px-3.5 py-3">
        <Chips>
          {!p.inventory ? (
            hasPullError ? (
              <Tag tone="danger" title={pullErrorTitle}>
                Pull failed
              </Tag>
            ) : (
              <Tag tone="muted">Awaiting SBOM</Tag>
            )
          ) : hasEmptyInventory(p) ? (
            <Tag tone="warn" title="The latest inventory has no components. The repository probably has no lockfile.">
              No components
            </Tag>
          ) : counts.length ? (
            <>
              {risk.kev > 0 && <KevTag>{risk.kev} KEV</KevTag>}
              {counts.map(([sev, n]) => (
                <SeverityTag key={sev} sev={sev} compact>
                  {n} {SEVERITY_LABEL[sev].toLowerCase()}
                </SeverityTag>
              ))}
            </>
          ) : (
            <Tag tone="ok">Clean</Tag>
          )}
          {risk.overdue > 0 && <Tag tone="danger">{risk.overdue} SLA overdue</Tag>}
        </Chips>
      </TableCell>
      <TableCell className="px-3.5 py-3 whitespace-nowrap">
        {!p.inventory ? (
          hasPullError ? (
            <div className="grid gap-0.5" title={pullErrorTitle}>
              <span className="font-medium text-danger-text">No inventory yet</span>
              {p.lastPullAttemptAt && (
                <span className="text-[11.5px] text-muted-foreground">
                  Failed {relativeTime(p.lastPullAttemptAt).toLowerCase()}
                </span>
              )}
            </div>
          ) : (
            <span className="text-muted-foreground">No inventory yet</span>
          )
        ) : (
          <div className="grid gap-0.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span
                className={isStale(p) ? 'font-semibold text-warn-text' : 'font-medium text-foreground'}
                title={`Last inventory received: ${formatDateTime(p.inventory)}`}
              >
                {relativeTime(p.inventory)}
              </span>
              {p.commit && p.commit !== '—' && (
                <span
                  className="inline-flex items-center gap-0.5 rounded bg-subtle px-1.5 py-px text-[11px] text-muted-foreground"
                  title={`Commit ${p.commit}`}
                >
                  <GitCommitHorizontalIcon className="size-3" />
                  <Mono className="text-[11px]">{p.commit}</Mono>
                </span>
              )}
              {hasPullError && (
                <Tag tone="danger" title={pullErrorTitle}>
                  Pull failed
                </Tag>
              )}
              {isStale(p) && <Tag tone="warn">Stale</Tag>}
            </div>
            <div
              className="text-[11.5px] text-muted-foreground"
              title={`Last vulnerability check (OSV/KEV/EPSS): ${formatDateTime(p.lastEvaluatedAt)}`}
            >
              Checked {relativeTime(p.lastEvaluatedAt).toLowerCase()}
            </div>
          </div>
        )}
      </TableCell>
      {showActionCol && (
        <TableCell className="px-2.5 py-3 text-right align-middle whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
          <div className="inline-flex items-center justify-end gap-1.5">
            {canFixWithAgent && (
              <Button
                type="button"
                size="sm"
                title={`Run a coding agent to fix all open vulnerabilities in ${p.name} and open one PR`}
                onClick={() =>
                  onTriggerAgent({
                    project: p,
                    scopeType: 'project',
                    findingCount: risk.open,
                    packageCount: risk.packages.size,
                  })
                }
              >
                <BotIcon data-icon="inline-start" />
                Fix
              </Button>
            )}
            {canCollect && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={collecting}
                title={`Collect ${p.name} now`}
                onClick={() => void onCollect(p)}
              >
                {collecting ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
                {collecting ? 'Collecting...' : 'Collect'}
              </Button>
            )}
          </div>
        </TableCell>
      )}
    </TableRow>
  )
}
