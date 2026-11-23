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
  ['Admin', 'Organization-wide only. Manages members, alert channels, default SLA policies, and integrations.'],
  ['Maintainer', 'Creates and configures projects, sets alert rules, accepts risk with expiration, and generates reports.'],
  ['Reader', 'Views the queue, projects, and reports they have access to, and adds comments.'],
]

export function MembersPage() {
  const { me } = useSession()
  if (!isAdmin(me)) return <Navigate to="/vulnerabilities" replace />

  return (
    <>
      <PageHeader
        title="Members"
        sub="Internal access at this stage. Each role applies to its assigned scope and everything beneath it."
        actions={
          <Button size="lg" onClick={simulateAction}>
            Invite
          </Button>
        }
      />
      <ListCard>
        {users.map((u) => (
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

      <SectionTitle>Roles</SectionTitle>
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
