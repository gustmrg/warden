import { useState, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router'
import { FolderPlusIcon, PlusIcon, SearchIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Chips, Empty, EmptyState, Note, PageHeader } from '@/components/page'
import { NewProjectDialog } from '@/components/new-project-dialog'
import { InventoryAge } from '@/components/inventory-age'
import { SeverityTag, Tag } from '@/components/tags'
import { formatDateTime } from '@/lib/dates'
import { SEVERITY_LABEL, getAdvisory, getGroup, isMaintainerSomewhere, isOverdue } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Project, Severity } from '@/types/domain'

export function ProjectsPage() {
  const { me, groups, projects, myProjects, loading, apiError } = useSession()
  const [creating, setCreating] = useState(false)
  const [search, setSearch] = useState('')
  const [groupFilter, setGroupFilter] = useState(ALL)
  const canCreate = isMaintainerSomewhere(me)

  const visibleGroups = groups.filter((g) => myProjects.some((p) => p.group === g.id))

  const q = search.trim().toLowerCase()
  const filteredProjects = myProjects.filter((p) => {
    if (groupFilter !== ALL && p.group !== groupFilter) return false
    if (q) {
      const hay = `${p.name} ${p.repoRef ?? ''} ${p.eco} ${getGroup(p.group).name}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })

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
          canCreate && (
            <Button size="lg" onClick={() => setCreating(true)}>
              <PlusIcon data-icon="inline-start" />
              New project
            </Button>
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
              onChange={(e) => setSearch(e.target.value)}
              className="pl-8"
            />
          </div>
          {visibleGroups.length > 1 && (
            <FilterSelect
              label="Client"
              value={groupFilter}
              onChange={setGroupFilter}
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
                <Th numeric>Components</Th>
                <Th>Vulnerabilities</Th>
                <Th>Inventory</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredProjects.map((p) => (
                <ProjectTableRow key={p.id} project={p} />
              ))}
            </TableBody>
          </Table>
        )}
      </Card>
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

function ProjectTableRow({ project: p }: { project: Project }) {
  const { findings } = useSession()
  const navigate = useNavigate()
  const open = findings.filter((f) => f.project === p.id && f.status === 'open')
  const overdue = open.filter(isOverdue).length
  const counts = (Object.keys(SEVERITY_LABEL) as Severity[])
    .map((sev) => [sev, open.filter((f) => getAdvisory(f.adv).sev === sev).length] as const)
    .filter(([, n]) => n > 0)

  return (
    <TableRow
      onClick={() => navigate(`/projects/${p.id}`)}
      className="cursor-pointer transition-colors hover:bg-hover"
    >
      <TableCell className="px-3.5 py-3">
        <Link
          to={`/projects/${p.id}`}
          onClick={(e) => e.stopPropagation()}
          className="font-semibold text-foreground hover:text-primary hover:underline"
        >
          {p.name}
        </Link>
        {p.repoRef && <div className="mt-0.5 font-mono text-[11.5px] text-muted-foreground">{p.repoRef}</div>}
      </TableCell>
      <TableCell className="px-3.5 py-3 text-muted-foreground">{getGroup(p.group).name}</TableCell>
      <TableCell className="px-3.5 py-3">
        {p.eco && p.eco !== '—' ? <Tag tone="muted">{p.eco}</Tag> : <span className="text-muted-foreground">—</span>}
      </TableCell>
      <TableCell className="px-3.5 py-3">
        <div className="font-medium">{p.mode === 'push' ? 'Push (CI)' : 'Pull'}</div>
        <div className="text-[11.5px] text-muted-foreground">every {p.interval}h</div>
      </TableCell>
      <TableCell className="px-3.5 py-3 text-right font-mono tabular-nums text-muted-foreground">
        {p.componentsCount ? p.componentsCount : '—'}
      </TableCell>
      <TableCell className="px-3.5 py-3">
        <Chips>
          {!p.inventory ? (
            <Tag tone="muted">Awaiting SBOM</Tag>
          ) : counts.length ? (
            counts.map(([sev, n]) => (
              <SeverityTag key={sev} sev={sev} compact>
                {n} {SEVERITY_LABEL[sev].toLowerCase()}
              </SeverityTag>
            ))
          ) : (
            <Tag tone="ok">Clean</Tag>
          )}
          {overdue > 0 && <Tag tone="danger">{overdue} SLA overdue</Tag>}
        </Chips>
      </TableCell>
      <TableCell className="px-3.5 py-3">
        <div>
          <InventoryAge project={p} />
        </div>
        <div className="text-[11.5px] text-muted-foreground" title="Last source evaluation (OSV/KEV/EPSS)">
          Sources: {formatDateTime(p.lastEvaluatedAt)}
        </div>
      </TableCell>
    </TableRow>
  )
}
