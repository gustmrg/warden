import { Navigate } from 'react-router'
import { Button } from '@/components/ui/button'
import { Chips, ListCard, Muted, PageHeader, Row, RowTitle, SectionTitle } from '@/components/page'
import { UserAvatar } from '@/components/layout/user-avatar'
import { Tag } from '@/components/tags'
import { users } from '@/mocks/data'
import { ROLE_LABEL, isAdmin, roleScopeLabel, userScopeSummary } from '@/lib/domain'
import { simulateAction } from '@/lib/simulate'
import { useSession } from '@/providers/session'

const ROLES_HELP: [string, string][] = [
  ['Admin', 'Só na organização. Membros, canais de alerta, políticas padrão de SLA e integrações.'],
  ['Mantenedor', 'Cria e configura projetos, define regras de alerta, aceita risco com expiração e gera relatórios.'],
  ['Leitor', 'Vê a fila, projetos e relatórios a que tem acesso, comenta.'],
]

export function MembersPage() {
  const { me } = useSession()
  if (!isAdmin(me)) return <Navigate to="/fila" replace />

  return (
    <>
      <PageHeader
        title="Membros"
        sub="Acesso interno nesta etapa. O papel vale para o nível atribuído e para tudo abaixo dele."
        actions={
          <Button size="lg" onClick={simulateAction}>
            Convidar
          </Button>
        }
      />
      <ListCard>
        {users.map(u => (
          <Row key={u.id}>
            <UserAvatar initials={u.initials} role={userScopeSummary(u).role} />
            <div className="min-w-0 flex-1">
              <RowTitle>{u.name}</RowTitle>
              <Muted>{u.email}</Muted>
            </div>
            <Chips className="justify-end">
              {u.roles.map((r, i) => (
                <Tag key={i}>
                  {ROLE_LABEL[r.role]} · {roleScopeLabel(r)}
                </Tag>
              ))}
            </Chips>
          </Row>
        ))}
      </ListCard>

      <SectionTitle>Papéis</SectionTitle>
      <ListCard>
        {ROLES_HELP.map(([title, text]) => (
          <Row key={title}>
            <div className="min-w-0 flex-1">
              <RowTitle>{title}</RowTitle>
              <Muted>{text}</Muted>
            </div>
          </Row>
        ))}
      </ListCard>
    </>
  )
}
