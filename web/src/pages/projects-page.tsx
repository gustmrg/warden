import { Button } from '@/components/ui/button'
import { Chips, ListCard, PageHeader, Row, RowSide, RowTitle, Muted, SectionTitle } from '@/components/page'
import { InventoryAge } from '@/components/inventory-age'
import { SeverityTag, Tag } from '@/components/tags'
import { groups, projects } from '@/mocks/data'
import { SEVERITY_LABEL, getAdvisory, isMaintainerSomewhere, isOverdue } from '@/lib/domain'
import { simulateAction } from '@/lib/simulate'
import { useSession } from '@/providers/session'
import type { Project, Severity } from '@/types/domain'

export function ProjectsPage() {
  const { me, myProjects } = useSession()
  const visibleGroups = groups.filter(g => myProjects.some(p => p.group === g.id))

  return (
    <>
      <PageHeader
        title="Projetos"
        sub={`1 repositório = 1 projeto. Você enxerga ${myProjects.length} de ${projects.length} projetos da organização.`}
        actions={
          isMaintainerSomewhere(me) && (
            <Button size="lg" onClick={simulateAction}>
              Novo projeto
            </Button>
          )
        }
      />
      {visibleGroups.map(g => (
        <section key={g.id}>
          <SectionTitle>
            {g.name} <span className="text-[12.5px] font-normal text-muted-foreground">· {g.compliance}</span>
          </SectionTitle>
          <ListCard>
            {myProjects
              .filter(p => p.group === g.id)
              .map(p => (
                <ProjectRow key={p.id} project={p} />
              ))}
          </ListCard>
        </section>
      ))}
    </>
  )
}

function ProjectRow({ project: p }: { project: Project }) {
  const { findings } = useSession()
  const open = findings.filter(f => f.project === p.id && f.status === 'open')
  const overdue = open.filter(isOverdue).length
  const counts = (Object.keys(SEVERITY_LABEL) as Severity[])
    .map(sev => [sev, open.filter(f => getAdvisory(f.adv).sev === sev).length] as const)
    .filter(([, n]) => n > 0)

  return (
    <Row to={`/projetos/${p.id}`}>
      <div className="min-w-0 flex-1">
        <RowTitle>{p.name}</RowTitle>
        <Muted>
          {p.eco} · {p.provider} · {p.mode === 'push' ? 'Via CI (nível 1)' : 'Acesso direto (nível 3)'} · a cada {p.interval}h
        </Muted>
        <Chips className="mt-1.5">
          {counts.length ? (
            counts.map(([sev, n]) => (
              <SeverityTag key={sev} sev={sev} compact>
                {n} {SEVERITY_LABEL[sev].toLowerCase()}
              </SeverityTag>
            ))
          ) : (
            <Tag tone="ok">Sem vulnerabilidades abertas</Tag>
          )}
          {overdue > 0 && <Tag tone="danger">{overdue} SLA vencido</Tag>}
        </Chips>
      </div>
      <RowSide>
        <div>
          Inventário: <InventoryAge project={p} />
        </div>
        <div>Fontes: hoje, 06:00</div>
      </RowSide>
    </Row>
  )
}
