import { ListCard, Muted, PageHeader, Row, RowSide, RowTitle } from '@/components/page'
import { Tag } from '@/components/tags'
import { sources } from '@/mocks/data'

export function SourcesPage() {
  return (
    <>
      <PageHeader title="Fontes" sub="As fontes são fixas e mantidas pela plataforma. Esta página mostra apenas o estado da sincronização." />
      <ListCard>
        {sources.map(s => (
          <Row key={s.name}>
            <div className="min-w-0 flex-1">
              <RowTitle>{s.name}</RowTitle>
              <Muted>{s.role}</Muted>
            </div>
            <RowSide>
              <Tag tone="ok">Sincronizada</Tag>
              <div>{s.sync}</div>
              <div>{s.info}</div>
            </RowSide>
          </Row>
        ))}
      </ListCard>
    </>
  )
}
