import { Chips, ListCard, Mono, Row } from '@/components/page'
import { Tag } from '@/components/tags'
import { cleanDeps } from '@/mocks/data'
import { useSession } from '@/providers/session'
import type { Project } from '@/types/domain'

interface DependencyRow {
  name: string
  version: string
  direct: boolean
  dev: boolean
  affected: boolean
}

export function DependenciesTab({ project }: { project: Project }) {
  const { findings } = useSession()

  const affected = new Map<string, DependencyRow>()
  for (const f of findings) {
    if (f.project === project.id && f.status !== 'resolved') {
      affected.set(f.pkg, { name: f.pkg, version: f.ver, direct: f.direct, dev: f.dev, affected: true })
    }
  }
  const rows: DependencyRow[] = [
    ...affected.values(),
    ...cleanDeps[project.eco].map(([name, version, direct, dev]) => ({ name, version, direct, dev, affected: false })),
  ]

  return (
    <>
      <p className="mb-4.5 text-[13.5px] text-muted-foreground">
        Inventário do commit <Mono>{project.commit}</Mono>. Mostrando {rows.length} de 214 componentes normalizados por <Mono>purl</Mono>.
      </p>
      <ListCard>
        {rows.map(d => (
          <Row key={d.name}>
            <div className="min-w-0 flex-1">
              <Mono className="font-semibold">{d.name}</Mono> <Mono className="text-muted-foreground">{d.version}</Mono>
            </div>
            <Chips>
              {d.dev && <Tag tone="muted">dev</Tag>}
              <Tag>{d.direct ? 'Direta' : 'Transitiva'}</Tag>
              {d.affected && <Tag tone="high">Afetada</Tag>}
            </Chips>
          </Row>
        ))}
      </ListCard>
    </>
  )
}
