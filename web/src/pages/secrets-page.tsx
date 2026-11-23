import { Empty, ListCard, Mono, Muted, Note, PageHeader, Row, RowSide, RowTitle } from '@/components/page'
import { SeverityTag } from '@/components/tags'
import { secrets } from '@/mocks/data'
import { relativeDay } from '@/lib/dates'
import { getProject } from '@/lib/domain'
import { useSession } from '@/providers/session'

export function SecretsPage() {
  const { myProjects } = useSession()
  const visible = new Set(myProjects.map(p => p.id))
  const list = secrets.filter(s => visible.has(s.project))

  return (
    <>
      <PageHeader title="Segredos vazados" sub="Chaves de API, senhas e credenciais commitadas nos repositórios." />
      <Note>
        Funcionalidade futura (Fase 6). O scanner roda em PRs e todos os branches no CI do cliente (nível 2) e envia só o achado + HMAC-SHA256
        com chave da organização. O segredo nunca sai do repositório.
      </Note>
      <ListCard>
        {list.length ? (
          list.map(s => (
            <Row key={`${s.project}-${s.file}`}>
              <div className="w-25 shrink-0">
                <SeverityTag sev={s.active === 'Ativa' ? 'critical' : 'medium'}>{s.active}</SeverityTag>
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
          <Empty>Nenhum segredo detectado nos seus projetos.</Empty>
        )}
      </ListCard>
      <p className="mt-2.5 text-[12.5px] text-muted-foreground">
        A correção é rotacionar a credencial. Apagar o commit não basta: o valor continua no histórico.
      </p>
    </>
  )
}
