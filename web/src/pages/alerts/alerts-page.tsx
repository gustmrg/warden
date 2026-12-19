import { useEffect, useState } from 'react'
import { Navigate, useNavigate, useParams } from 'react-router'
import { toast } from 'sonner'
import { PlusIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent } from '@/components/ui/tabs'
import { ListCard, Muted, PageHeader, PaddedCard, Row } from '@/components/page'
import { AlertRuleDialog } from '@/components/alert-rules'
import { ChannelIcon } from '@/components/channel-icon'
import { LineTabsList } from '@/components/line-tabs'
import { AddChannelDialog } from '@/pages/alerts/add-channel-dialog'
import { ChannelsTab } from '@/pages/alerts/channels-tab'
import { RulesTab } from '@/pages/alerts/rules-tab'
import { fetchAlertConfigApi } from '@/lib/api'
import { isAdmin, isMaintainerSomewhere } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { AlertRule } from '@/types/domain'

export function AlertsPage() {
  const { tab } = useParams()
  const navigate = useNavigate()
  const { me, projects, alertChannels, setAlertChannels } = useSession()
  const channels = alertChannels ?? []
  const [rules, setRules] = useState<AlertRule[]>([])
  // When the session already knows there are no channels, show onboarding right away and revalidate in the background.
  const [loading, setLoading] = useState(alertChannels?.length !== 0)
  const [addChannelOpen, setAddChannelOpen] = useState(false)
  const [ruleDialog, setRuleDialog] = useState<{ open: boolean; channelId?: string }>({ open: false })

  const maintainer = isMaintainerSomewhere(me)

  useEffect(() => {
    if (!maintainer) return
    fetchAlertConfigApi()
      .then((data) => {
        setAlertChannels(data.channels)
        setRules(data.rules)
      })
      .catch((err) => toast.error(err instanceof Error ? err.message : 'Failed to load alert settings'))
      .finally(() => setLoading(false))
  }, [maintainer, setAlertChannels])

  if (!maintainer) return <Navigate to="/vulnerabilities" replace />
  const admin = isAdmin(me)
  const active = tab === 'channels' ? 'channels' : 'rules'
  const newRule = (channelId?: string) => setRuleDialog({ open: true, channelId })

  return (
    <>
      <PageHeader title="Alerts" sub="Choose which new vulnerabilities Warden posts to your Discord channels." />

      {loading ? (
        <ListCard>
          {[0, 1, 2].map((i) => (
            <Row key={i}>
              <Skeleton className="size-8 rounded-md" />
              <div className="grid flex-1 gap-1.5">
                <Skeleton className="h-4 w-40" />
                <Skeleton className="h-3 w-64 max-w-full" />
              </div>
            </Row>
          ))}
        </ListCard>
      ) : channels.length === 0 ? (
        <PaddedCard className="flex flex-col items-center px-6 py-10 text-center">
          <ChannelIcon type="discord" size="lg" />
          <h2 className="mt-3.5 mb-1 text-base font-semibold">Connect your first Discord channel</h2>
          <p className="mb-4.5 max-w-md text-[13.5px] text-muted-foreground">
            Warden posts new vulnerabilities through a channel webhook. You decide which alerts each channel gets: by
            severity, CISA KEV and per project.
          </p>
          {admin ? (
            <Button size="lg" onClick={() => setAddChannelOpen(true)}>
              <PlusIcon data-icon="inline-start" />
              Connect Discord channel
            </Button>
          ) : (
            <Muted>Ask an organization admin to connect a channel.</Muted>
          )}
        </PaddedCard>
      ) : (
        <Tabs value={active} onValueChange={(slug) => navigate(`/alerts/${slug}`, { replace: true })} className="gap-3.5">
          <LineTabsList
            tabs={[
              { slug: 'rules', label: 'Rules' },
              {
                slug: 'channels',
                label: (
                  <>
                    Channels <span className="text-xs font-normal text-muted-foreground">{channels.length}</span>
                  </>
                ),
              },
            ]}
          />
          <TabsContent value="rules">
            <RulesTab channels={channels} rules={rules} setRules={setRules} projects={projects} onNewRule={() => newRule()} />
          </TabsContent>
          <TabsContent value="channels">
            <ChannelsTab
              channels={channels}
              rules={rules}
              onAddChannel={() => setAddChannelOpen(true)}
              onNewRule={newRule}
            />
          </TabsContent>
        </Tabs>
      )}

      <AddChannelDialog
        open={addChannelOpen}
        onOpenChange={setAddChannelOpen}
        projects={projects}
        rules={rules}
        onChannelCreated={(c) =>
          setAlertChannels((list) => [...(list ?? []), c].sort((a, b) => a.name.localeCompare(b.name)))
        }
        onRuleCreated={(r) => setRules((list) => [...list, r])}
      />
      <AlertRuleDialog
        open={ruleDialog.open}
        onOpenChange={(open) => setRuleDialog((d) => ({ ...d, open }))}
        channels={channels}
        rules={rules}
        projects={projects}
        initialChannelId={ruleDialog.channelId}
        onCreated={(rule) => {
          setRules((list) => [...list, rule])
          setRuleDialog({ open: false })
        }}
      />
    </>
  )
}
