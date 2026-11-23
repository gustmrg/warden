import { Navigate, useNavigate, useParams } from 'react-router'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Breadcrumb, Empty, ListCard, Note, PageHeader } from '@/components/page'
import { InventoryAge } from '@/components/inventory-age'
import { AccessTab } from '@/pages/project/access-tab'
import { ConfigTab } from '@/pages/project/config-tab'
import { DependenciesTab } from '@/pages/project/dependencies-tab'
import { VulnerabilitiesTab } from '@/pages/project/vulnerabilities-tab'
import { daysAgo, formatDate, formatDateTime } from '@/lib/dates'
import { getGroup, hasRole, isStale } from '@/lib/domain'
import { useSession } from '@/providers/session'

const TABS = [
  { slug: 'vulnerabilidades', label: 'Vulnerabilidades', maintainerOnly: false },
  { slug: 'dependencias', label: 'Dependências', maintainerOnly: false },
  { slug: 'configuracao', label: 'Configuração', maintainerOnly: true },
  { slug: 'acesso', label: 'Acesso', maintainerOnly: true },
] as const

export function ProjectPage() {
  const { id, tab } = useParams()
  const { me, myProjects, loading } = useSession()
  const navigate = useNavigate()

  if (loading) {
    return (
      <ListCard>
        <Empty>Carregando projeto...</Empty>
      </ListCard>
    )
  }

  const p = myProjects.find((x) => x.id === id)
  if (!p) return <Navigate to="/projetos" replace />

  const tabs = TABS.filter((t) => !t.maintainerOnly || hasRole(me, p, 'maintainer'))
  const active = tabs.find((t) => t.slug === tab)?.slug ?? 'vulnerabilidades'
  const age = daysAgo(p.inventory)

  return (
    <>
      <Breadcrumb to="/projetos" label="Projetos" current={getGroup(p.group).name} />
      <PageHeader
        title={p.name}
        sub={
          <>
            {p.eco} · {p.provider} · Último inventário: {p.inventory ? formatDate(p.inventory) : 'nenhum'} (
            <InventoryAge project={p} />) · Última consulta às fontes: {formatDateTime(p.lastEvaluatedAt)}
          </>
        }
      />
      {isStale(p) && (
        <Note tone="warn">
          O inventário tem {age} dias (acima do limite de {p.staleDays} dias). As fontes foram consultadas, mas contra um build antigo:
          dependências adicionadas depois não estão sendo avaliadas.
        </Note>
      )}

      <Tabs value={active} onValueChange={(slug) => navigate(`/projetos/${p.id}/${slug}`, { replace: true })} className="gap-3.5">
        <TabsList variant="line" className="h-auto! w-full flex-wrap justify-start rounded-none border-b p-0">
          {tabs.map((t) => (
            <TabsTrigger
              key={t.slug}
              value={t.slug}
              className="mb-[-1px] flex-none rounded-none px-3 py-2 text-muted-foreground after:bottom-0! after:bg-primary data-active:font-semibold data-active:text-primary dark:data-active:text-primary"
            >
              {t.label}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="vulnerabilidades">
          <VulnerabilitiesTab project={p} />
        </TabsContent>
        <TabsContent value="dependencias">
          <DependenciesTab project={p} />
        </TabsContent>
        <TabsContent value="configuracao">
          <ConfigTab key={p.id} project={p} />
        </TabsContent>
        <TabsContent value="acesso">
          <AccessTab project={p} />
        </TabsContent>
      </Tabs>
    </>
  )
}
