import { Button } from '@/components/ui/button'
import { ListCard, Muted, Row, RowSide, RowTitle } from '@/components/page'
import { Tag } from '@/components/tags'
import { users } from '@/mocks/data'
import { ROLE_LABEL, roleIn } from '@/lib/domain'
import { simulateAction } from '@/lib/simulate'
import type { Project } from '@/types/domain'

export function AccessTab({ project }: { project: Project }) {
  const access = users.flatMap(u => {
    const r = roleIn(u, project)
    return r ? [{ user: u, ...r }] : []
  })

  return (
    <>
      <ListCard>
        {access.map(({ user, role, origin }) => (
          <Row key={user.id}>
            <div className="min-w-0 flex-1">
              <RowTitle>{user.name}</RowTitle>
              <Muted>{user.email}</Muted>
            </div>
            <RowSide>
              <Tag>{ROLE_LABEL[role]}</Tag>
              <div>{origin}</div>
            </RowSide>
          </Row>
        ))}
      </ListCard>
      <Button variant="outline" size="lg" className="mt-3" onClick={simulateAction}>
        Adicionar pessoa a este projeto
      </Button>
    </>
  )
}
