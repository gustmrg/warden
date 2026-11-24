import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { PlusIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { ListCard, Note, SectionTitle } from '@/components/page'
import { AlertRuleDialog, AlertRuleRow } from '@/components/alert-rules'
import { deleteAlertRuleApi, fetchAlertConfigApi } from '@/lib/api'
import type { AlertChannel, AlertRule, Project } from '@/types/domain'

export function ProjectAlertsSection({ project: p }: { project: Project }) {
  const [channels, setChannels] = useState<AlertChannel[]>([])
  const [rules, setRules] = useState<AlertRule[]>([])
  const [loaded, setLoaded] = useState(false)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [deletingId, setDeletingId] = useState<string | null>(null)

  useEffect(() => {
    fetchAlertConfigApi()
      .then((data) => {
        setChannels(data.channels)
        setRules(data.rules)
      })
      .catch(() => {
        // ignore if offline
      })
      .finally(() => setLoaded(true))
  }, [p.id])

  if (!loaded) return null

  const projectRules = rules.filter((r) => r.projectId === p.id)
  const defaultRules = rules.filter((r) => r.projectId === null)
  const usingDefaults = projectRules.length === 0
  const channelById = (id: string) => channels.find((c) => c.id === id)

  const remove = async (r: AlertRule) => {
    setDeletingId(r.id)
    try {
      await deleteAlertRuleApi(r.id)
      setRules((list) => list.filter((x) => x.id !== r.id))
      toast.success(projectRules.length === 1 ? 'Rule removed — project now follows the default rules' : 'Rule removed')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove rule')
    } finally {
      setDeletingId(null)
    }
  }

  return (
    <>
      <div className="mt-5.5 mb-2 flex flex-wrap items-center gap-3">
        <SectionTitle className="m-0 flex-1">Alerts</SectionTitle>
        {channels.length > 0 && (
          <Button variant="outline" size="sm" onClick={() => setDialogOpen(true)}>
            <PlusIcon data-icon="inline-start" />
            {usingDefaults ? 'Add project rule' : 'Add rule'}
          </Button>
        )}
      </div>

      {channels.length === 0 ? (
        <Note>
          No alert channels yet. Connect a Discord channel on the{' '}
          <Link to="/alerts" className="text-primary hover:underline">
            Alerts
          </Link>{' '}
          page first.
        </Note>
      ) : usingDefaults ? (
        <>
          <Note>
            {defaultRules.length > 0
              ? 'This project follows the organization default rules below. Adding a project rule replaces them for this project only.'
              : 'There are no default rules and this project has none of its own, so it sends no alerts.'}
          </Note>
          {defaultRules.length > 0 && (
            <ListCard>
              {defaultRules.map((r) => (
                <AlertRuleRow key={r.id} rule={r} channel={channelById(r.channelId)} />
              ))}
            </ListCard>
          )}
        </>
      ) : (
        <ListCard>
          {projectRules.map((r) => (
            <AlertRuleRow
              key={r.id}
              rule={r}
              channel={channelById(r.channelId)}
              onDelete={() => remove(r)}
              deleting={deletingId === r.id}
            />
          ))}
        </ListCard>
      )}

      <AlertRuleDialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        channels={channels}
        rules={rules}
        projectId={p.id}
        onCreated={(rule) => {
          setRules((list) => [...list, rule])
          setDialogOpen(false)
        }}
      />
    </>
  )
}
