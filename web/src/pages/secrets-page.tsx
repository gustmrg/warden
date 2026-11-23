import { Empty, ListCard, Mono, Muted, Note, PageHeader, Row, RowSide, RowTitle } from '@/components/page'
import { SeverityTag } from '@/components/tags'
import { secrets } from '@/mocks/data'
import { relativeDay } from '@/lib/dates'
import { getProject } from '@/lib/domain'
import { useSession } from '@/providers/session'

export function SecretsPage() {
  const { myProjects } = useSession()
  const visible = new Set(myProjects.map((p) => p.id))
  const list = secrets.filter((s) => visible.has(s.project))

  return (
    <>
      <PageHeader title="Leaked secrets" sub="API keys, passwords, and credentials committed to repositories." />
      <Note>
        Upcoming feature (Phase 6). The scanner runs on PRs and all branches in client CI (level 2) and sends only the finding +
        organization-keyed HMAC-SHA256. The secret never leaves the repository.
      </Note>
      <ListCard>
        {list.length ? (
          list.map((s) => (
            <Row key={`${s.project}-${s.file}`}>
              <div className="w-25 shrink-0">
                <SeverityTag sev={s.active === 'Active' ? 'critical' : 'medium'}>{s.active}</SeverityTag>
              </div>
              <div className="min-w-0 flex-1">
                <RowTitle>{s.rule}</RowTitle>
                <Muted>
                  <Mono>{s.file}</Mono>
                </Muted>
                <Muted>
                  <Mono>{s.masked}</Mono>
                </Muted>
              </div>
              <RowSide>
                <div>{getProject(s.project).name}</div>
                <div>
                  commit <Mono className="text-xs">{s.commit}</Mono> · {relativeDay(s.seen)}
                </div>
              </RowSide>
            </Row>
          ))
        ) : (
          <Empty>No leaked secrets detected in your projects.</Empty>
        )}
      </ListCard>
      <p className="mt-2.5 text-[12.5px] text-muted-foreground">
        Remediation requires rotating the credential. Deleting the commit is not enough — the value remains in Git history.
      </p>
    </>
  )
}
