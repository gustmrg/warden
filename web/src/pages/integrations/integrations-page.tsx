import { Navigate, useNavigate, useParams } from 'react-router'
import { Tabs, TabsContent } from '@/components/ui/tabs'
import { LineTabsList } from '@/components/line-tabs'
import { PageHeader } from '@/components/page'
import { CodingAgentsTab } from '@/pages/integrations/coding-agents-tab'
import { ConnectionsTab } from '@/pages/integrations/connections-tab'
import { GitCredentialsTab } from '@/pages/integrations/git-credentials-tab'
import { isAdmin } from '@/lib/domain'
import { useSession } from '@/providers/session'

const TABS = [
  { slug: 'git-credentials', label: 'Git credentials' },
  { slug: 'connections', label: 'Connections' },
  { slug: 'coding-agents', label: 'Coding agents' },
] as const

export function IntegrationsPage() {
  const { tab } = useParams()
  const navigate = useNavigate()
  const { me } = useSession()

  if (!isAdmin(me)) return <Navigate to="/vulnerabilities" replace />
  const active = TABS.find((t) => t.slug === tab)?.slug ?? 'git-credentials'

  return (
    <>
      <PageHeader title="Integrations" sub="Organization-wide Git access, external connections, and coding agents used by Warden." />
      <Tabs value={active} onValueChange={(slug) => navigate(`/integrations/${slug}`, { replace: true })} className="gap-3.5">
        <LineTabsList tabs={TABS} />
        <TabsContent value="git-credentials">
          <GitCredentialsTab />
        </TabsContent>
        <TabsContent value="connections">
          <ConnectionsTab />
        </TabsContent>
        <TabsContent value="coding-agents">
          <CodingAgentsTab />
        </TabsContent>
      </Tabs>
    </>
  )
}
