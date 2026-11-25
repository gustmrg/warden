import { useState, type FormEvent, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router'
import { SearchIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Chips, Empty, Field, Mono, Note, PaddedCard, PageHeader } from '@/components/page'
import { InventoryAge } from '@/components/inventory-age'
import { SeverityTag, Tag } from '@/components/tags'
import { createProjectApi } from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import { SEVERITY_LABEL, getAdvisory, getGroup, isMaintainerSomewhere, isOverdue } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Project, Severity } from '@/types/domain'

export function ProjectsPage() {
  const { me, groups, projects, myProjects, loading, apiError, refresh } = useSession()
  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')
  const [repoRef, setRepoRef] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [createdToken, setCreatedToken] = useState<{ projectName: string; token: string } | null>(null)
  const [search, setSearch] = useState('')
  const [groupFilter, setGroupFilter] = useState(ALL)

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

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault()
    const trimmed = name.trim()
    if (!trimmed) {
      toast.error('Please enter a project name.')
      return
    }
    setSubmitting(true)
    try {
      const res = await createProjectApi({
        name: trimmed,
        repoRef: repoRef.trim() || undefined,
      })
      setCreatedToken({ projectName: res.project.name, token: res.ingestToken.token })
      setName('')
      setRepoRef('')
      setCreating(false)
      await refresh()
      toast.success(`Project "${res.project.name}" created`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create project')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Projects"
        sub={`1 repository = 1 project. Showing ${myProjects.length} of ${projects.length} projects in the organization.`}
        actions={
          isMaintainerSomewhere(me) && (
            <Button size="lg" onClick={() => setCreating((v) => !v)}>
              {creating ? 'Close' : 'New project'}
            </Button>
          )
        }
      />

      {apiError && (
        <Note tone="warn" className="mb-4">
          Unable to connect to the API ({apiError}).
        </Note>
      )}

      {creating && (
        <PaddedCard className="mb-4">
          <form onSubmit={handleCreate} className="space-y-3">
            <div className="grid grid-cols-2 gap-3 max-md:grid-cols-1">
              <Field label="Project name" htmlFor="new-project-name">
                <Input
                  id="new-project-name"
                  autoFocus
                  placeholder="e.g. my-api"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </Field>
              <Field label="Repository (optional)" htmlFor="new-project-repo">
                <Input
                  id="new-project-repo"
                  placeholder="e.g. username/my-api"
                  value={repoRef}
                  onChange={(e) => setRepoRef(e.target.value)}
                />
              </Field>
            </div>
            <div className="flex gap-2">
              <Button type="submit" size="lg" disabled={submitting}>
                {submitting && <Spinner data-icon="inline-start" />}
                {submitting ? 'Creating...' : 'Create & generate token'}
              </Button>
              <Button type="button" variant="outline" size="lg" onClick={() => setCreating(false)}>
                Cancel
              </Button>
            </div>
          </form>
        </PaddedCard>
      )}

      {createdToken && (
        <PaddedCard className="mb-4">
          <Note tone="ok">
            <b>Token generated for {createdToken.projectName}</b> (shown once):{' '}
            <Mono className="select-all font-bold">{createdToken.token}</Mono>
          </Note>
          <p className="mt-2 text-xs text-muted-foreground">
            Run this inside your local repository to send the first SBOM:
          </p>
          <pre className="mt-1.5 overflow-x-auto rounded-md border bg-code px-3.5 py-3 font-mono text-xs leading-normal">
{`docker run --rm -v "$PWD":/src aquasec/trivy:0.58.1 fs --scanners "" --include-dev-deps --list-all-pkgs --format json /src > inventory.json
curl -fsS -X POST ${window.location.origin}/api/v1/ingest \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer ${createdToken.token}" \\
  -H "X-Commit: $(git rev-parse HEAD)" \\
  --data-binary @inventory.json`}
          </pre>
          <Button variant="outline" size="sm" className="mt-2.5" onClick={() => setCreatedToken(null)}>
            Got it, close
          </Button>
        </PaddedCard>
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
          <Empty>No projects registered yet. Click "New project" to get started.</Empty>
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
