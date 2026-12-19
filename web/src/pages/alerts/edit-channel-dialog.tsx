import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Field } from '@/components/page'
import { updateAlertChannelApi } from '@/lib/api'
import { CHANNEL_PLATFORMS, channelNameSchema } from '@/lib/alerts'
import type { AlertChannel } from '@/types/domain'

export function EditChannelDialog({
  channel,
  onClose,
  onSaved,
}: {
  channel: AlertChannel | null
  onClose: () => void
  onSaved: (channel: AlertChannel) => void
}) {
  return (
    <Dialog open={channel !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-md">
        {channel && <EditChannelForm key={channel.id} channel={channel} onCancel={onClose} onSaved={onSaved} />}
      </DialogContent>
    </Dialog>
  )
}

function EditChannelForm({
  channel,
  onCancel,
  onSaved,
}: {
  channel: AlertChannel
  onCancel: () => void
  onSaved: (channel: AlertChannel) => void
}) {
  const platform = CHANNEL_PLATFORMS[channel.type]
  const [name, setName] = useState(channel.name)
  const [webhookUrl, setWebhookUrl] = useState('')
  const [errors, setErrors] = useState<{ name?: string; webhookUrl?: string }>({})
  const [saving, setSaving] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const parsedName = channelNameSchema.safeParse(name)
    if (!parsedName.success) {
      setErrors({ name: parsedName.error.issues[0]?.message })
      return
    }

    const rotating = webhookUrl.trim() !== ''
    setErrors({})
    setSaving(true)
    try {
      const { channel: updated } = await updateAlertChannelApi(channel.id, {
        name: parsedName.data,
        ...(rotating ? { webhookUrl: webhookUrl.trim() } : {}),
      })
      toast.success(rotating ? `#${updated.name} updated and webhook replaced` : `#${updated.name} updated`)
      onSaved(updated)
    } catch (err) {
      const message = err instanceof Error ? err.message.replace(/^API error \(\d+\): /, '') : 'Failed to update the channel.'
      // With a new webhook, server errors are almost always about it (format or rejected by the provider).
      setErrors(rotating ? { webhookUrl: message } : { name: message })
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={submit} noValidate className="grid gap-4">
      <DialogHeader>
        <DialogTitle>Edit #{channel.name}</DialogTitle>
        <DialogDescription className="text-[12.5px]">Rename the channel or replace its webhook. Rules keep sending to it.</DialogDescription>
      </DialogHeader>

      <div>
        <Field label="Channel name" htmlFor="edit-channel-name">
          <div className="relative">
            <span className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-muted-foreground">#</span>
            <Input
              id="edit-channel-name"
              className="pl-6"
              value={name}
              onChange={(e) => setName(e.target.value)}
              aria-invalid={!!errors.name}
              autoFocus
            />
          </div>
          {errors.name && <p className="mt-1.25 text-[11.5px] text-danger-text">{errors.name}</p>}
        </Field>

        <Field label="New webhook URL (optional)" htmlFor="edit-channel-url" className="mb-0">
          <Input
            id="edit-channel-url"
            type="password"
            autoComplete="off"
            placeholder="Leave blank to keep the current webhook"
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
            aria-invalid={!!errors.webhookUrl}
          />
          {errors.webhookUrl ? (
            <p className="mt-1.25 text-[11.5px] text-danger-text">{errors.webhookUrl}</p>
          ) : (
            <p className="mt-1.25 text-[11.5px] text-muted-foreground">
              Current: {channel.targetHint}. A new URL is verified with {platform.label} and stored encrypted.
            </p>
          )}
        </Field>
      </div>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onCancel} disabled={saving}>
          Cancel
        </Button>
        <Button type="submit" disabled={saving}>
          {saving && <Spinner data-icon="inline-start" />}
          {saving ? (webhookUrl.trim() ? 'Verifying...' : 'Saving...') : 'Save changes'}
        </Button>
      </DialogFooter>
    </form>
  )
}
