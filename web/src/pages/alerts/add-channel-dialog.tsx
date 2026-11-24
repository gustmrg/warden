import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { z } from 'zod'
import { CircleCheckIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Field, LinkButton } from '@/components/page'
import { AlertRuleFields } from '@/components/alert-rules'
import { ChannelIcon } from '@/components/channel-icon'
import { createAlertChannelApi, createAlertRuleApi, testAlertChannelApi } from '@/lib/api'
import { CHANNEL_PLATFORMS, DEFAULT_RULE, type RuleDraft } from '@/lib/alerts'
import type { AlertChannel, AlertRule, ChannelType, Project } from '@/types/domain'

interface AddChannelDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  projects: Project[]
  rules: AlertRule[]
  onChannelCreated: (channel: AlertChannel) => void
  onRuleCreated: (rule: AlertRule) => void
}

/** Fluxo em dois passos: conectar o canal e, em seguida, criar a primeira regra que roteia alertas para ele. */
export function AddChannelDialog({ open, onOpenChange, ...rest }: AddChannelDialogProps) {
  const [channel, setChannel] = useState<AlertChannel | null>(null)

  const close = (routed: boolean) => {
    if (channel && !routed) {
      toast.warning(`#${channel.name} won't receive alerts until a rule routes to it.`)
    }
    setChannel(null)
    onOpenChange(false)
  }

  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close(false))}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
        {open &&
          (channel ? (
            <RouteStep
              channel={channel}
              projects={rest.projects}
              rules={rest.rules}
              onRuleCreated={(rule) => {
                rest.onRuleCreated(rule)
                close(true)
              }}
              onSkip={() => close(false)}
            />
          ) : (
            <ConnectStep
              type="discord"
              onCancel={() => close(false)}
              onConnected={(c) => {
                rest.onChannelCreated(c)
                setChannel(c)
              }}
            />
          ))}
      </DialogContent>
    </Dialog>
  )
}

function StepHeader({ type, step, title, description }: { type: ChannelType; step: number; title: string; description: string }) {
  return (
    <DialogHeader className="flex-row items-center gap-3">
      <ChannelIcon type={type} size="lg" />
      <div className="grid gap-1">
        <span className="text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">Step {step} of 2</span>
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription className="text-[12.5px]">{description}</DialogDescription>
      </div>
    </DialogHeader>
  )
}

const connectSchema = z.object({
  name: z
    .string()
    .trim()
    .transform((v) => v.replace(/^#/, ''))
    .pipe(z.string().min(1, 'Enter the channel name.').max(80, 'Maximum is 80 characters.')),
  webhookUrl: z.string().trim().min(1, 'Paste the webhook URL.'),
})

function ConnectStep({
  type,
  onConnected,
  onCancel,
}: {
  type: ChannelType
  onConnected: (channel: AlertChannel) => void
  onCancel: () => void
}) {
  const platform = CHANNEL_PLATFORMS[type]
  const [name, setName] = useState('')
  const [webhookUrl, setWebhookUrl] = useState('')
  const [errors, setErrors] = useState<{ name?: string; webhookUrl?: string }>({})
  const [saving, setSaving] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const result = connectSchema.safeParse({ name, webhookUrl })
    if (!result.success) {
      const fieldErrors = z.flattenError(result.error).fieldErrors
      setErrors({ name: fieldErrors.name?.[0], webhookUrl: fieldErrors.webhookUrl?.[0] })
      return
    }

    setErrors({})
    setSaving(true)
    try {
      const { channel } = await createAlertChannelApi({ type, ...result.data })
      onConnected(channel)
    } catch (err) {
      // Erros do servidor aqui são quase sempre sobre o webhook (formato ou rejeitado pelo Discord)
      setErrors({
        webhookUrl: err instanceof Error ? err.message.replace(/^API error \(\d+\): /, '') : 'Failed to connect the channel.',
      })
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={submit} noValidate className="grid gap-4">
      <StepHeader
        type={type}
        step={1}
        title={`Connect a ${platform.label} channel`}
        description="Warden posts to the channel through a webhook. No bot or extra permissions needed."
      />

      <div>
        <Field label="Channel name" htmlFor="channel-name">
          <div className="relative">
            <span className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-muted-foreground">#</span>
            <Input
              id="channel-name"
              className="pl-6"
              placeholder="security-alerts"
              value={name}
              onChange={(e) => setName(e.target.value)}
              aria-invalid={!!errors.name}
              autoFocus
            />
          </div>
          {errors.name && <p className="mt-1.25 text-[11.5px] text-danger-text">{errors.name}</p>}
        </Field>

        <Field label="Webhook URL" htmlFor="channel-url" className="mb-2">
          <Input
            id="channel-url"
            type="password"
            autoComplete="off"
            placeholder={platform.placeholder}
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
            aria-invalid={!!errors.webhookUrl}
          />
          {errors.webhookUrl ? (
            <p className="mt-1.25 text-[11.5px] text-danger-text">{errors.webhookUrl}</p>
          ) : (
            <p className="mt-1.25 text-[11.5px] text-muted-foreground">Verified with {platform.label} and stored encrypted.</p>
          )}
        </Field>

        <details className="group rounded-md border px-3 py-2 text-[12.5px]">
          <summary className="cursor-pointer font-medium text-primary select-none">Where do I find the webhook URL?</summary>
          <ol className="mt-2 mb-0.5 list-decimal space-y-1 pl-4.5 text-text-secondary">
            {platform.webhookSteps.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ol>
        </details>
      </div>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onCancel} disabled={saving}>
          Cancel
        </Button>
        <Button type="submit" disabled={saving}>
          {saving && <Spinner data-icon="inline-start" />}
          {saving ? 'Verifying...' : 'Connect channel'}
        </Button>
      </DialogFooter>
    </form>
  )
}

function RouteStep({
  channel,
  projects,
  rules,
  onRuleCreated,
  onSkip,
}: {
  channel: AlertChannel
  projects: Project[]
  rules: AlertRule[]
  onRuleCreated: (rule: AlertRule) => void
  onSkip: () => void
}) {
  const [draft, setDraft] = useState<RuleDraft>({ ...DEFAULT_RULE, channelId: channel.id, projectId: null })
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)

  const sendTest = async () => {
    setTesting(true)
    try {
      await testAlertChannelApi(channel.id)
      toast.success(`Test message sent to #${channel.name}`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to send test message')
    } finally {
      setTesting(false)
    }
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setSaving(true)
    try {
      const { rule } = await createAlertRuleApi(draft)
      toast.success(`#${channel.name} is ready to receive alerts`)
      onRuleCreated(rule)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create rule')
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={submit} noValidate className="grid gap-4">
      <StepHeader
        type={channel.type}
        step={2}
        title={`Choose what goes to #${channel.name}`}
        description="A channel only receives alerts that a rule routes to it."
      />

      <div className="flex flex-wrap items-center gap-2 rounded-md border border-ok-border bg-ok-soft px-3 py-2 text-[12.5px] text-ok-text">
        <CircleCheckIcon className="size-4" />
        <span className="flex-1 font-medium">#{channel.name} connected</span>
        <LinkButton onClick={sendTest} disabled={testing} className="text-[12.5px]">
          {testing ? 'Sending...' : 'Send test message'}
        </LinkButton>
      </div>

      <AlertRuleFields value={draft} onChange={setDraft} projects={projects} rules={rules} />

      <DialogFooter>
        <Button type="button" variant="ghost" onClick={onSkip} disabled={saving}>
          Skip for now
        </Button>
        <Button type="submit" disabled={saving}>
          {saving && <Spinner data-icon="inline-start" />}
          Create rule
        </Button>
      </DialogFooter>
    </form>
  )
}
