import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { PlusIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { ListCard, Note, Section } from '@/components/page'
import { AlertRuleDialog, AlertRuleRow, EditAlertRuleDialog } from '@/components/alert-rules'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { deleteAlertRuleApi, fetchAlertConfigApi } from '@/lib/api'
import type { AlertChannel, AlertRule, Project } from '@/types/domain'

export function ProjectAlertsSection({ project: p }: { project: Project }) {
  const [channels, setChannels] = useState<AlertChannel[]>([])
  const [rules, setRules] = useState<AlertRule[]>([])
  const [loaded, setLoaded] = useState(false)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [ruleToRemove, setRuleToRemove] = useState<AlertRule | null>(null)
  const [ruleToEdit, setRuleToEdit] = useState<AlertRule | null>(null)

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
    try {
      await deleteAlertRuleApi(r.id)
      setRules((list) => list.filter((x) => x.id !== r.id))
      toast.success(projectRules.length === 1 ? 'Rule removed — project now follows the default rules' : 'Rule removed')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove rule')
    }
  }

  return (
    <>
      <Section
        title="Alerts"
        actions={
          channels.length > 0 && (
            <Button variant="outline" size="sm" onClick={() => setDialogOpen(true)}>
              <PlusIcon data-icon="inline-start" />
              {usingDefaults ? 'Add project rule' : 'Add rule'}
            </Button>
          )
        }
      >
        {channels.length === 0 ? (
          <Note>
            No alert channels yet. Connect a Discord channel on the{' '}
            <Link to="/alerts/channels" className="text-primary hover:underline">
              Alerts → Channels
            </Link>{' '}
            first.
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
                onEdit={() => setRuleToEdit(r)}
                onRemove={() => setRuleToRemove(r)}
              />
            ))}
          </ListCard>
        )}
      </Section>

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
      <EditAlertRuleDialog
        rule={ruleToEdit}
        scopeLabel={p.name}
        channels={channels}
        rules={rules}
        onClose={() => setRuleToEdit(null)}
        onSaved={(updated) => {
          setRules((list) => list.map((r) => (r.id === updated.id ? updated : r)))
          setRuleToEdit(null)
        }}
      />
      {ruleToRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setRuleToRemove(null)}
          title="Remove this rule?"
          description={
            projectRules.length === 1
              ? `This is the project's last rule, so ${p.name} will follow the organization default rules again.`
              : `#${channelById(ruleToRemove.channelId)?.name ?? 'unknown'} stops receiving the alerts this rule sends for ${p.name}.`
          }
          confirmLabel="Remove rule"
          onConfirm={() => remove(ruleToRemove)}
        />
      )}
    </>
  )
}
