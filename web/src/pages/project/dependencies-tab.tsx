import { useEffect, useState } from 'react'
import { SearchIcon } from 'lucide-react'
import { Input } from '@/components/ui/input'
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
        <p className="text-[13.5px] text-muted-foreground">
          {commitSha ? (
            <>
              Inventário do commit <Mono>{commitSha.slice(0, 7)}</Mono>. {deps.length} componentes normalizados por <Mono>purl</Mono>.
            </>
          ) : (
            'Nenhum inventário recebido ainda para este projeto.'
          )}
        </p>
        {deps.length > 0 && (
          <div className="relative w-64">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              type="search"
              placeholder="Filtrar pacote..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="pl-8"
            />
          </div>
        )}
      </div>

      <ListCard>
        {loading ? (
          <Empty>Carregando dependências...</Empty>
        ) : filtered.length === 0 ? (
          <Empty>Nenhuma dependência encontrada.</Empty>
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
                <Tag>{d.isDirect ? 'Direta' : 'Transitiva'}</Tag>
                {d.affected && <Tag tone="high">Afetada</Tag>}
              </Chips>
            </Row>
          ))
        )}
      </ListCard>
    </>
  )
}
