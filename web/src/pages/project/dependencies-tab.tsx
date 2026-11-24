import { useEffect, useState } from 'react'
import { SearchIcon } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Chips, Empty, ListCard, Mono, Row } from '@/components/page'
import { Tag } from '@/components/tags'
import { fetchProjectDependenciesApi } from '@/lib/api'
import type { Project, ProjectDependency } from '@/types/domain'

export function DependenciesTab({ project }: { project: Project }) {
  const [deps, setDeps] = useState<ProjectDependency[]>([])
  const [commitSha, setCommitSha] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')

  useEffect(() => {
    let active = true
    setLoading(true)
    fetchProjectDependenciesApi(project.id)
      .then((res) => {
        if (!active) return
        setDeps(res.dependencies)
        setCommitSha(res.commitSha)
      })
      .catch(() => {
        if (active) setDeps([])
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [project.id])

  const q = search.trim().toLowerCase()
  const filtered = q
    ? deps.filter(
        (d) =>
          d.name.toLowerCase().includes(q) ||
          d.version.toLowerCase().includes(q) ||
          d.ecosystem.toLowerCase().includes(q),
      )
    : deps

  return (
    <>
      <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
        {loading ? (
          <Skeleton className="h-4 w-80 max-w-full" />
        ) : (
          <p className="text-[13.5px] text-muted-foreground">
            {commitSha ? (
              <>
                Inventory from commit <Mono>{commitSha.slice(0, 7)}</Mono>. {deps.length} components normalized by <Mono>purl</Mono>.
              </>
            ) : (
              'No inventory received for this project yet.'
            )}
          </p>
        )}
        {deps.length > 0 && (
          <div className="relative w-64">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              type="search"
              placeholder="Filter package..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="pl-8"
            />
          </div>
        )}
      </div>

      <ListCard aria-busy={loading}>
        {loading ? (
          <DependenciesSkeleton />
        ) : filtered.length === 0 ? (
          <Empty>No dependencies found.</Empty>
        ) : (
          filtered.map((d) => (
            <Row key={`${d.purl}::${d.manifestPath}`}>
              <div className="min-w-0 flex-1">
                <Mono className="font-semibold">{d.name}</Mono>{' '}
                <Mono className="text-muted-foreground">{d.version}</Mono>
                {d.introducedBy && (
                  <span className="ml-2 text-xs text-muted-foreground">
                    via <Mono>{d.introducedBy}</Mono>
                  </span>
                )}
              </div>
              <Chips>
                <Tag tone="muted">{d.ecosystem}</Tag>
                {d.isDev && <Tag tone="muted">dev</Tag>}
                <Tag>{d.isDirect ? 'Direct' : 'Transitive'}</Tag>
                {d.affected && <Tag tone="high">Affected</Tag>}
              </Chips>
            </Row>
          ))
        )}
      </ListCard>
    </>
  )
}

const SKELETON_NAME_WIDTHS = ['w-40', 'w-56', 'w-32', 'w-48', 'w-36', 'w-52', 'w-44', 'w-28']

function DependenciesSkeleton() {
  return (
    <>
      {SKELETON_NAME_WIDTHS.map((width, i) => (
        <Row key={i}>
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <Skeleton className={`h-4 ${width}`} />
            <Skeleton className="h-4 w-14" />
          </div>
          <Chips>
            <Skeleton className="h-5.5 w-12 rounded-full" />
            <Skeleton className="h-5.5 w-18 rounded-full" />
          </Chips>
        </Row>
      ))}
    </>
  )
}
