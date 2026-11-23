import { FindingRow } from '@/components/finding-row'
import { Empty, ListCard, SectionTitle } from '@/components/page'
import { byPriority } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Project } from '@/types/domain'

export function VulnerabilitiesTab({ project }: { project: Project }) {
  const { findings } = useSession()
  const list = findings.filter(f => f.project === project.id).sort(byPriority)
  const open = list.filter(f => f.status === 'open')
  const closed = list.filter(f => f.status !== 'open')
  const from = [
    { label: 'Projetos', to: '/projetos' },
    { label: project.name, to: `/projetos/${project.id}/vulnerabilidades` },
  ]

  return (
    <>
      <ListCard>
        {open.length ? open.map(f => <FindingRow key={f.id} finding={f} from={from} />) : <Empty>Nenhuma vulnerabilidade aberta.</Empty>}
      </ListCard>
      {closed.length > 0 && (
        <>
          <SectionTitle>Encerradas ou triadas</SectionTitle>
          <ListCard>
            {closed.map(f => (
              <FindingRow key={f.id} finding={f} showOpenStatus from={from} />
            ))}
          </ListCard>
        </>
      )}
    </>
  )
}
