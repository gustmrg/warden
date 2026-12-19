import { useState, type FormEvent, type ReactNode } from 'react'
import { toast } from 'sonner'
import { ArrowRightIcon, MoreHorizontalIcon, PencilIcon, Trash2Icon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Spinner } from '@/components/ui/spinner'
import { Chips, Field, Note, Row } from '@/components/page'
import { ChannelIcon } from '@/components/channel-icon'
import { FilterSelect } from '@/components/filter-select'
import { Segmented } from '@/components/segmented'
import { Tag } from '@/components/tags'
import { createAlertRuleApi, updateAlertRuleApi } from '@/lib/api'
import { DEFAULT_RULE, SEVERITY_OPTIONS, describeRuleSentence, severityLabel, type RuleDraft } from '@/lib/alerts'
import type { AlertChannel, AlertRule, Project, RuleSeverity } from '@/types/domain'

const ORG_SCOPE = 'org'

function RuleChips({ rule }: { rule: Omit<RuleDraft, 'channelId' | 'projectId'> }) {
  return (
    <Chips>
      <Tag tone={rule.minSeverity}>{severityLabel(rule.minSeverity)}</Tag>
      {rule.includeKev && rule.minSeverity !== 'low' && <Tag tone="kev">KEV always</Tag>}
      <Tag>{rule.includeDev ? 'Prod + dev' : 'Production only'}</Tag>
      {rule.notifyOnboarding && <Tag tone="muted">Onboarding summary</Tag>}
    </Chips>
  )
}

export function AlertRuleRow({
  rule,
  channel,
  onEdit,
  onRemove,
}: {
  rule: AlertRule
  channel: AlertChannel | undefined
  onEdit?: () => void
  onRemove?: () => void
}) {
  return (
    <Row className="gap-x-3 gap-y-1.5 py-2.5">
      <div className="min-w-0 flex-1 max-md:basis-full">
        <RuleChips rule={rule} />
      </div>
      <div className="flex min-w-0 items-center gap-1.5 text-[13px]">
        <ArrowRightIcon className="size-3.5 shrink-0 text-muted-foreground" aria-label="sends to" />
        {channel && <ChannelIcon type={channel.type} size="sm" />}
        <span className="truncate font-medium">{channel ? `#${channel.name}` : 'Unknown channel'}</span>
      </div>
      {(onEdit || onRemove) && (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label="Rule actions" className="max-md:ml-auto">
              <MoreHorizontalIcon />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            {onEdit && (
              <DropdownMenuItem onSelect={onEdit}>
                <PencilIcon />
                Edit rule
              </DropdownMenuItem>
            )}
            {onEdit && onRemove && <DropdownMenuSeparator />}
            {onRemove && (
              <DropdownMenuItem variant="destructive" onSelect={onRemove}>
                <Trash2Icon />
                Remove rule
              </DropdownMenuItem>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </Row>
  )
}

function OptionCheckbox({
  checked,
  onChange,
  title,
  description,
}: {
  checked: boolean
  onChange: (v: boolean) => void
  title: ReactNode
  description: ReactNode
}) {
  return (
    <label className="flex cursor-pointer items-start gap-2.5 rounded-md border px-3 py-2.5 transition-colors hover:bg-hover">
      <Checkbox className="mt-0.5" checked={checked} onCheckedChange={(v) => onChange(v === true)} />
      <span>
        <span className="block text-[13.5px] font-medium">{title}</span>
        <span className="block text-xs text-muted-foreground">{description}</span>
      </span>
    </label>
  )
}

/**
 * Rule fields. Without `channels` the channel is fixed; without `projects` the scope is fixed.
 * `rules` (existing rules) is used to warn when the rule will replace the organization defaults.
 */
export function AlertRuleFields({
  value,
  onChange,
  channels,
  projects,
  rules,
}: {
  value: RuleDraft
  onChange: (next: RuleDraft) => void
  channels?: AlertChannel[]
  projects?: Project[]
  rules: AlertRule[]
}) {
  const set = <K extends keyof RuleDraft>(key: K, v: RuleDraft[K]) => onChange({ ...value, [key]: v })
  const orgRuleCount = rules.filter((r) => r.projectId === null).length
  const replacesDefaults =
    value.projectId !== null && orgRuleCount > 0 && !rules.some((r) => r.projectId === value.projectId)

  return (
    <div className="grid gap-3.5">
      {(channels || projects) && (
        <div className="grid gap-x-3.5 sm:grid-cols-2">
          {channels && (
            <Field label="Send to" htmlFor="rule-channel" className="mb-0">
              <FilterSelect
                id="rule-channel"
                label="Channel"
                value={value.channelId}
                onChange={(v) => set('channelId', v)}
                options={channels.map((c): [string, string] => [c.id, `#${c.name}`])}
              />
            </Field>
          )}
          {projects && (
            <Field label="For" htmlFor="rule-scope" className="mb-0">
              <FilterSelect
                id="rule-scope"
                label="Applies to"
                value={value.projectId ?? ORG_SCOPE}
                onChange={(v) => set('projectId', v === ORG_SCOPE ? null : v)}
                options={[[ORG_SCOPE, 'All projects (default)'], ...projects.map((p): [string, string] => [p.id, p.name])]}
              />
            </Field>
          )}
        </div>
      )}

      <Field label="Minimum severity" className="mb-0">
        <Segmented value={value.minSeverity} onChange={(v) => set('minSeverity', v as RuleSeverity)} options={SEVERITY_OPTIONS} />
      </Field>

      <div className="grid gap-2">
        <OptionCheckbox
          checked={value.includeKev}
          onChange={(v) => set('includeKev', v)}
          title="Always alert on CISA KEV"
          description="Actively exploited vulnerabilities, regardless of severity."
        />
        <OptionCheckbox
          checked={value.includeDev}
          onChange={(v) => set('includeDev', v)}
          title="Include devDependencies"
          description="By default only production dependencies trigger alerts."
        />
        <OptionCheckbox
          checked={value.notifyOnboarding}
          onChange={(v) => set('notifyOnboarding', v)}
          title="Onboarding summary"
          description="One baseline message when a project sends its first inventory, instead of every historical finding."
        />
      </div>

      <div className="rounded-md bg-subtle px-3 py-2.5 text-[12.5px] text-text-secondary">{describeRuleSentence(value)}</div>

      {replacesDefaults && (
        <Note tone="warn" className="mb-0">
          This project currently follows {orgRuleCount} organization default {orgRuleCount === 1 ? 'rule' : 'rules'}. Once it
          has its own rule, the defaults stop applying to it.
        </Note>
      )}
    </div>
  )
}

/** Rule creation dialog. `projectId` fixes the scope (project tab); otherwise the user picks it. */
export function AlertRuleDialog({
  open,
  onOpenChange,
  channels,
  rules,
  projects,
  projectId,
  initialChannelId,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  channels: AlertChannel[]
  rules: AlertRule[]
  projects?: Project[]
  projectId?: string
  initialChannelId?: string
  onCreated: (rule: AlertRule) => void
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
        {/* Remount on open so the form always starts from the defaults */}
        {open && (
          <RuleDialogBody
            channels={channels}
            rules={rules}
            projects={projectId ? undefined : projects}
            projectId={projectId}
            initialChannelId={initialChannelId}
            onCreated={onCreated}
            onCancel={() => onOpenChange(false)}
          />
        )}
      </DialogContent>
    </Dialog>
  )
}

function RuleDialogBody({
  channels,
  rules,
  projects,
  projectId,
  initialChannelId,
  onCreated,
  onCancel,
}: {
  channels: AlertChannel[]
  rules: AlertRule[]
  projects?: Project[]
  projectId?: string
  initialChannelId?: string
  onCreated: (rule: AlertRule) => void
  onCancel: () => void
}) {
  const [draft, setDraft] = useState<RuleDraft>({ ...DEFAULT_RULE, channelId: initialChannelId ?? channels[0]?.id ?? '', projectId: projectId ?? null })
  const [saving, setSaving] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setSaving(true)
    try {
      const { rule } = await createAlertRuleApi(draft)
      toast.success('Alert rule created')
      onCreated(rule)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create rule')
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={submit} noValidate className="grid gap-4">
      <DialogHeader>
        <DialogTitle>New alert rule</DialogTitle>
        <DialogDescription>Choose which new vulnerabilities are sent to a channel.</DialogDescription>
      </DialogHeader>
      <AlertRuleFields value={draft} onChange={setDraft} channels={channels} projects={projects} rules={rules} />
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onCancel} disabled={saving}>
          Cancel
        </Button>
        <Button type="submit" disabled={saving || !draft.channelId}>
          {saving && <Spinner data-icon="inline-start" />}
          Create rule
        </Button>
      </DialogFooter>
    </form>
  )
}

/** Edits a rule's channel and filters; its scope is shown but cannot change. */
export function EditAlertRuleDialog({
  rule,
  scopeLabel,
  channels,
  rules,
  onClose,
  onSaved,
}: {
  rule: AlertRule | null
  scopeLabel: string
  channels: AlertChannel[]
  rules: AlertRule[]
  onClose: () => void
  onSaved: (rule: AlertRule) => void
}) {
  return (
    <Dialog open={rule !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
        {rule && (
          <EditRuleBody
            key={rule.id}
            rule={rule}
            scopeLabel={scopeLabel}
            channels={channels}
            rules={rules}
            onCancel={onClose}
            onSaved={onSaved}
          />
        )}
      </DialogContent>
    </Dialog>
  )
}

function EditRuleBody({
  rule,
  scopeLabel,
  channels,
  rules,
  onCancel,
  onSaved,
}: {
  rule: AlertRule
  scopeLabel: string
  channels: AlertChannel[]
  rules: AlertRule[]
  onCancel: () => void
  onSaved: (rule: AlertRule) => void
}) {
  const [draft, setDraft] = useState<RuleDraft>(rule)
  const [saving, setSaving] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setSaving(true)
    try {
      const { channelId, minSeverity, includeKev, includeDev, notifyOnboarding } = draft
      const { rule: updated } = await updateAlertRuleApi(rule.id, {
        channelId,
        minSeverity,
        includeKev,
        includeDev,
        notifyOnboarding,
      })
      toast.success('Alert rule updated')
      onSaved(updated)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update rule')
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={submit} noValidate className="grid gap-4">
      <DialogHeader>
        <DialogTitle>Edit alert rule</DialogTitle>
        <DialogDescription>
          Applies to <b className="font-medium text-foreground">{scopeLabel}</b>. To change the scope, create a new rule.
        </DialogDescription>
      </DialogHeader>
      <AlertRuleFields value={draft} onChange={setDraft} channels={channels} rules={rules} />
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onCancel} disabled={saving}>
          Cancel
        </Button>
        <Button type="submit" disabled={saving || !draft.channelId}>
          {saving && <Spinner data-icon="inline-start" />}
          Save changes
        </Button>
      </DialogFooter>
    </form>
  )
}
