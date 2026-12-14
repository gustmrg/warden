import { Navigate, useNavigate, useParams } from 'react-router'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Breadcrumb, Empty, ListCard, Note, PageHeader } from '@/components/page'
import { InventoryAge } from '@/components/inventory-age'
import { AccessTab } from '@/pages/project/access-tab'
import { ConfigTab } from '@/pages/project/config-tab'
import { DependenciesTab } from '@/pages/project/dependencies-tab'
import { SecurityTab } from '@/pages/project/security-tab'
import { VulnerabilitiesTab } from '@/pages/project/vulnerabilities-tab'
import { daysAgo, formatDate, formatDateTime } from '@/lib/dates'
import { LOCKFILES_DOCS_URL, hasEmptyInventory, hasRole, isStale } from '@/lib/domain'
import { useSession } from '@/providers/session'

const TABS = [
  { slug: 'vulnerabilities', label: 'Vulnerabilities', maintainerOnly: false },
  { slug: 'dependencies', label: 'Dependencies', maintainerOnly: false },
  { slug: 'security', label: 'Security', maintainerOnly: false },
  { slug: 'settings', label: 'Settings', maintainerOnly: true },
  { slug: 'access', label: 'Access', maintainerOnly: true },
] as const

export function ProjectPage() {
  const { id, tab } = useParams()
  const { me, myProjects, loading } = useSession()
  const navigate = useNavigate()

  if (loading) {
    return (
      <ListCard>
        <Empty>Loading project...</Empty>
      </ListCard>
    )
  }

  const p = myProjects.find((x) => x.id === id)
  if (!p) return <Navigate to="/projects" replace />

  const tabs = TABS.filter((t) => !t.maintainerOnly || hasRole(me, p, 'maintainer'))
  const active = tabs.find((t) => t.slug === tab)?.slug ?? 'vulnerabilities'
  const age = daysAgo(p.inventory)

  return (
    <>
      <Breadcrumb items={[{ label: 'Projects', to: '/projects' }, { label: p.name }]} />
      <PageHeader
        title={p.name}
        sub={
          <>
            {p.ecosystems?.length ? p.ecosystems.join(', ') : '—'} · {p.provider} · Last inventory: {p.inventory ? formatDate(p.inventory) : 'none'} (
            <InventoryAge project={p} />) · Last source check: {formatDateTime(p.lastEvaluatedAt)}
          </>
        }
      />
      {p.mode === 'pull' && p.lastPullError && (
        <Note tone="warn">
          <b>Last repository pull failed</b>
          {p.lastPullAttemptAt && <> ({formatDateTime(p.lastPullAttemptAt)})</>}: {p.lastPullError}
          {hasRole(me, p, 'maintainer') && active !== 'settings' && (
            <>
              {' '}
              <button
                type="button"
                onClick={() => navigate(`/projects/${p.id}/settings`)}
                className="font-medium underline hover:no-underline"
              >
                Check settings
              </button>
            </>
          )}
        </Note>
      )}
      {hasEmptyInventory(p) && (
        <Note tone="warn">
          <b>The latest inventory has no components</b>, so nothing is being checked for vulnerabilities. This usually means
          the repository has no lockfile Trivy can read (for example, a .NET project without <code>packages.lock.json</code>).{' '}
          <a href={LOCKFILES_DOCS_URL} target="_blank" rel="noreferrer" className="font-medium underline hover:no-underline">
            See which files Warden needs
          </a>
        </Note>
      )}
      {isStale(p) && (
        <Note tone="warn">
          Inventory is {age} days old (above the {p.staleDays}-day threshold). Sources were checked, but against an outdated build:
          dependencies added since then are not being evaluated.
        </Note>
      )}

      <Tabs value={active} onValueChange={(slug) => navigate(`/projects/${p.id}/${slug}`, { replace: true })} className="gap-3.5">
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
        <TabsContent value="vulnerabilities">
          <VulnerabilitiesTab project={p} />
        </TabsContent>
        <TabsContent value="dependencies">
          <DependenciesTab project={p} />
        </TabsContent>
        <TabsContent value="security">
          <SecurityTab project={p} />
        </TabsContent>
        <TabsContent value="settings">
          <ConfigTab key={p.id} project={p} />
        </TabsContent>
        <TabsContent value="access">
          <AccessTab project={p} />
        </TabsContent>
      </Tabs>
    </>
  )
}
