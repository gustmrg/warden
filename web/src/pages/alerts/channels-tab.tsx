import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { MoreHorizontalIcon, PencilIcon, PlusIcon, SendIcon, Trash2Icon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { ListCard, Muted, Row, RowTitle, TabToolbar } from '@/components/page'
import { ChannelIcon } from '@/components/channel-icon'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Tag } from '@/components/tags'
import { EditChannelDialog } from '@/pages/alerts/edit-channel-dialog'
import { deleteAlertChannelApi, testAlertChannelApi } from '@/lib/api'
import { isAdmin } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { AlertChannel, AlertRule } from '@/types/domain'

export function ChannelsTab({
  channels,
  rules,
  onAddChannel,
  onNewRule,
}: {
  channels: AlertChannel[]
  rules: AlertRule[]
  onAddChannel: () => void
  onNewRule: (channelId: string) => void
}) {
  const { me, setAlertChannels } = useSession()
  const admin = isAdmin(me)
  const [channelToRemove, setChannelToRemove] = useState<AlertChannel | null>(null)
  const [channelToEdit, setChannelToEdit] = useState<AlertChannel | null>(null)

  const ruleCount = (channelId: string) => rules.filter((r) => r.channelId === channelId).length

  const sendTest = async (c: AlertChannel) => {
    const id = toast.loading(`Sending test message to #${c.name}...`)
    try {
      await testAlertChannelApi(c.id)
      toast.success(`Test message sent to #${c.name}`, { id })
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to send test message', { id })
    }
  }

  const removeChannel = async (c: AlertChannel) => {
    try {
      await deleteAlertChannelApi(c.id)
      setAlertChannels((list) => (list ?? []).filter((x) => x.id !== c.id))
      toast.success(`#${c.name} removed`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove channel')
    }
  }

  return (
    <>
      <TabToolbar
        action={
          admin && (
            <Button size="lg" onClick={onAddChannel}>
              <PlusIcon data-icon="inline-start" />
              Add channel
            </Button>
          )
        }
      >
        A channel only receives what a rule sends to it.
      </TabToolbar>

      <ListCard>
        {channels.map((c) => {
          const count = ruleCount(c.id)
          return (
            <Row key={c.id}>
              <ChannelIcon type={c.type} />
              <div className="min-w-0 flex-1">
                <RowTitle>#{c.name}</RowTitle>
                <Muted>{c.targetHint}</Muted>
              </div>
              {count > 0 ? (
                <Link to={`/alerts/rules?channel=${c.id}`} className="text-[12.5px] text-primary hover:underline">
                  Used by {count} {count === 1 ? 'rule' : 'rules'}
                </Link>
              ) : (
                <Tag tone="warn" title="Add a rule so this channel receives alerts">
                  No rules · receives nothing
                </Tag>
              )}
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="ghost" size="icon-sm" aria-label={`Actions for #${c.name}`}>
                    <MoreHorizontalIcon />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem onSelect={() => onNewRule(c.id)}>
                    <PlusIcon />
                    Add rule for this channel
                  </DropdownMenuItem>
                  {admin && (
                    <>
                      <DropdownMenuItem onSelect={() => setChannelToEdit(c)}>
                        <PencilIcon />
                        Edit channel
                      </DropdownMenuItem>
                      <DropdownMenuItem onSelect={() => void sendTest(c)}>
                        <SendIcon />
                        Send test message
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" disabled={count > 0} onSelect={() => setChannelToRemove(c)}>
                        <Trash2Icon />
                        {count > 0 ? 'Remove channel (remove its rules first)' : 'Remove channel'}
                      </DropdownMenuItem>
                    </>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            </Row>
          )
        })}
      </ListCard>

      <EditChannelDialog
        channel={channelToEdit}
        onClose={() => setChannelToEdit(null)}
        onSaved={(updated) => {
          setAlertChannels((list) =>
            (list ?? []).map((x) => (x.id === updated.id ? updated : x)).sort((a, b) => a.name.localeCompare(b.name)),
          )
          setChannelToEdit(null)
        }}
      />
      {channelToRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setChannelToRemove(null)}
          title={`Remove #${channelToRemove.name}?`}
          description="Warden deletes the stored webhook and stops posting to this channel. The Discord channel itself is not changed."
          confirmLabel="Remove channel"
          onConfirm={() => removeChannel(channelToRemove)}
        />
      )}
    </>
  )
}
