import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { MoreHorizontalIcon, PencilIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { FilterSelect } from '@/components/filter-select'
import { Empty, Field, LinkButton, ListCard, Mono, Muted, Row, RowSide, RowTitle, SkeletonRows, TabToolbar } from '@/components/page'
import { Tag } from '@/components/tags'
import { createAgentProfileApi, deleteAgentProfileApi, fetchAgentProfilesApi, updateAgentProfileApi } from '@/lib/api'
import { MAX_AGENT_TIMEOUT_MINUTES, buildAgentCommand, formatArgs, parseArgs } from '@/lib/agent-command'
import { CODING_AGENTS_DOCS_URL } from '@/lib/domain'
import type { AgentPreset, AgentProfile } from '@/types/domain'

const AGENT_PRESET_META: Record<AgentPreset, { label: string; defaultBinary: string; modelPlaceholder: string }> = {
  claude: { label: 'Claude Code', defaultBinary: 'claude', modelPlaceholder: 'e.g. claude-sonnet-4-6' },
  codex: { label: 'Codex CLI', defaultBinary: 'codex', modelPlaceholder: 'e.g. o3 or gpt-5-codex' },
  opencode: { label: 'OpenCode', defaultBinary: 'opencode', modelPlaceholder: 'e.g. anthropic/claude-sonnet-4-6' },
  gemini: { label: 'Gemini CLI', defaultBinary: 'gemini', modelPlaceholder: 'e.g. gemini-2.5-pro' },
  pi: { label: 'Pi Coding Agent', defaultBinary: 'pi', modelPlaceholder: 'e.g. anthropic/claude-sonnet-4-6' },
  custom: { label: 'Custom CLI', defaultBinary: '', modelPlaceholder: 'Optional model flag value' },
}

const AGENT_PRESET_OPTIONS: [AgentPreset, string][] = (
  Object.entries(AGENT_PRESET_META) as [AgentPreset, (typeof AGENT_PRESET_META)[AgentPreset]][]
).map(([key, meta]) => [key, meta.label])

function formatTimeoutMinutes(seconds: number): string {
  const mins = Math.round(seconds / 60)
  return `${mins} min`
}

export function CodingAgentsTab() {
  const [profiles, setProfiles] = useState<AgentProfile[]>([])
  const [loading, setLoading] = useState(true)
  const [addOpen, setAddOpen] = useState(false)
  const [editing, setEditing] = useState<AgentProfile | null>(null)
  const [toRemove, setToRemove] = useState<AgentProfile | null>(null)

  const load = useCallback(async () => {
    try {
      setProfiles(await fetchAgentProfilesApi())
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load coding agent profiles')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const remove = async (ap: AgentProfile) => {
    try {
      await deleteAgentProfileApi(ap.id)
      toast.success(`Agent profile "${ap.name}" removed`)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove agent profile')
    }
  }

  return (
    <>
      <TabToolbar
        action={
          <Button size="lg" onClick={() => setAddOpen(true)}>
            <PlusIcon data-icon="inline-start" />
            Add agent profile
          </Button>
        }
      >
        Coding agent CLIs the Warden worker runs to fix vulnerabilities and open pull requests.{' '}
        <a href={CODING_AGENTS_DOCS_URL} target="_blank" rel="noreferrer" className="text-primary hover:underline">
          Learn more
        </a>
      </TabToolbar>

      {loading ? (
        <SkeletonRows />
      ) : (
        <ListCard>
          {profiles.length ? (
            profiles.map((ap) => (
              <Row key={ap.id}>
                <div className="min-w-0 flex-1">
                  <RowTitle className="flex flex-wrap items-center gap-1.5">
                    <span>{ap.name}</span>
                    <Tag tone="neutral">{AGENT_PRESET_META[ap.preset].label}</Tag>
                    {ap.isDefault && <Tag tone="ok">Default</Tag>}
                    {!ap.enabled && <Tag tone="muted">Disabled</Tag>}
                  </RowTitle>
                  <Muted className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span>
                      CLI: <Mono className="text-[11.5px]">{ap.binary}</Mono>
                    </span>
                    {ap.model && (
                      <span>
                        · Model: <Mono className="text-[11.5px]">{ap.model}</Mono>
                      </span>
                    )}
                    <span>· Timeout: {formatTimeoutMinutes(ap.timeoutSeconds)}</span>
                    {ap.extraArgs.length > 0 && <span>· {ap.extraArgs.length} extra args</span>}
                  </Muted>
                </div>
                <RowSide className="flex-row flex-wrap items-center max-md:items-center">
                  <Tag>
                    {ap.projectCount === 0
                      ? 'No overrides'
                      : `${ap.projectCount} ${ap.projectCount === 1 ? 'project' : 'projects'}`}
                  </Tag>
                  <Button variant="ghost" size="sm" onClick={() => setEditing(ap)}>
                    <PencilIcon className="size-3.5" />
                    Edit
                  </Button>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button variant="ghost" size="icon-sm" aria-label={`More actions for ${ap.name}`}>
                        <MoreHorizontalIcon />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem variant="destructive" onSelect={() => setToRemove(ap)}>
                        <Trash2Icon />
                        Remove profile
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </RowSide>
              </Row>
            ))
          ) : (
            <Empty>
              No coding agent profiles configured yet.{' '}
              <LinkButton className="font-medium" onClick={() => setAddOpen(true)}>
                Add the first one
              </LinkButton>
            </Empty>
          )}
        </ListCard>
      )}

      <AgentProfileDialog open={addOpen} onOpenChange={setAddOpen} onSaved={load} isFirst={profiles.length === 0} />
      <EditAgentProfileDialog profile={editing} onClose={() => setEditing(null)} onSaved={load} />
      {toRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setToRemove(null)}
          title={`Remove "${toRemove.name}"?`}
          description={
            toRemove.projectCount > 0
              ? `${toRemove.projectCount} ${toRemove.projectCount === 1 ? 'project uses' : 'projects use'} this profile and will fall back to the organization default.`
              : 'Users can no longer pick this profile when they trigger a fix.'
          }
          confirmLabel="Remove profile"
          onConfirm={() => remove(toRemove)}
        />
      )}
    </>
  )
}

function AgentProfileDialog({
  open,
  onOpenChange,
  onSaved,
  isFirst,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSaved: () => Promise<void>
  isFirst: boolean
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
        {open && (
          <AgentProfileForm
            mode="create"
            initial={{
              name: '',
              preset: 'claude',
              binary: 'claude',
              model: '',
              extraArgs: '',
              timeoutMinutes: '15',
              isDefault: isFirst,
              enabled: true,
            }}
            onClose={() => onOpenChange(false)}
            onSaved={onSaved}
          />
        )}
      </DialogContent>
    </Dialog>
  )
}

function EditAgentProfileDialog({
  profile,
  onClose,
  onSaved,
}: {
  profile: AgentProfile | null
  onClose: () => void
  onSaved: () => Promise<void>
}) {
  return (
    <Dialog open={profile !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
        {profile && (
          <AgentProfileForm
            key={profile.id}
            mode="edit"
            profileId={profile.id}
            initial={{
              name: profile.name,
              preset: profile.preset,
              binary: profile.binary,
              model: profile.model ?? '',
              extraArgs: formatArgs(profile.extraArgs),
              timeoutMinutes: String(Math.round(profile.timeoutSeconds / 60)),
              isDefault: profile.isDefault,
              enabled: profile.enabled,
            }}
            onClose={onClose}
            onSaved={onSaved}
          />
        )}
      </DialogContent>
    </Dialog>
  )
}

interface AgentFormState {
  name: string
  preset: AgentPreset
  binary: string
  model: string
  extraArgs: string
  timeoutMinutes: string
  isDefault: boolean
  enabled: boolean
}

function AgentProfileForm({
  mode,
  profileId,
  initial,
  onClose,
  onSaved,
}: {
  mode: 'create' | 'edit'
  profileId?: string
  initial: AgentFormState
  onClose: () => void
  onSaved: () => Promise<void>
}) {
  const [form, setForm] = useState<AgentFormState>(initial)
  const [saving, setSaving] = useState(false)

  const presetMeta = AGENT_PRESET_META[form.preset]
  const parsedArgs = parseArgs(form.extraArgs)
  const commandBinary = form.binary.trim() || presetMeta.defaultBinary || 'agent'
  const commandArgs = parsedArgs.ok ? buildAgentCommand(form.preset, form.model, parsedArgs.args) : null

  const handlePresetChange = (next: AgentPreset) => {
    setForm((prev) => {
      const prevDefault = AGENT_PRESET_META[prev.preset].defaultBinary
      const nextDefault = AGENT_PRESET_META[next].defaultBinary
      const shouldUpdateBinary = !prev.binary.trim() || prev.binary.trim() === prevDefault
      return {
        ...prev,
        preset: next,
        binary: shouldUpdateBinary ? nextDefault : prev.binary,
      }
    })
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!parsedArgs.ok) {
      toast.error(`Extra CLI arguments: ${parsedArgs.error}`)
      return
    }
    const mins = Number(form.timeoutMinutes)
    if (!Number.isInteger(mins) || mins < 1 || mins > MAX_AGENT_TIMEOUT_MINUTES) {
      toast.error(`Timeout must be a whole number of minutes between 1 and ${MAX_AGENT_TIMEOUT_MINUTES}`)
      return
    }
    const payload = {
      name: form.name.trim(),
      preset: form.preset,
      binary: form.binary.trim(),
      model: form.model.trim() || null,
      extraArgs: parsedArgs.args,
      timeoutSeconds: Math.round(mins * 60),
      isDefault: form.enabled ? form.isDefault : false,
      enabled: form.enabled,
    }
    if (!payload.name || !payload.binary) return

    setSaving(true)
    try {
      if (mode === 'create') {
        await createAgentProfileApi(payload)
        toast.success(`Agent profile "${payload.name}" added`)
      } else if (profileId) {
        await updateAgentProfileApi(profileId, payload)
        toast.success(`Agent profile "${payload.name}" updated`)
      }
      onClose()
      await onSaved()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save coding agent profile')
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-4">
      <DialogHeader>
        <DialogTitle>{mode === 'create' ? 'Add coding agent profile' : 'Edit coding agent profile'}</DialogTitle>
        <DialogDescription className="text-[12.5px]">
          Define the CLI executable and options the Warden worker invokes when remediating a vulnerability.
        </DialogDescription>
      </DialogHeader>

      <div>
        <Field label="Display name" htmlFor="agent-name">
          <Input
            id="agent-name"
            placeholder="e.g. Claude Code (Sonnet)"
            value={form.name}
            onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
            maxLength={80}
            autoFocus
          />
        </Field>

        <div className="grid grid-cols-2 gap-3 max-sm:grid-cols-1">
          <Field label="CLI preset" htmlFor="agent-preset">
            <FilterSelect
              id="agent-preset"
              label="CLI preset"
              value={form.preset}
              onChange={(v) => handlePresetChange(v as AgentPreset)}
              options={AGENT_PRESET_OPTIONS}
            />
          </Field>

          <Field label="Executable name or path" htmlFor="agent-binary">
            <Input
              id="agent-binary"
              placeholder={presetMeta.defaultBinary || 'e.g. /usr/local/bin/my-agent'}
              value={form.binary}
              onChange={(e) => setForm((f) => ({ ...f, binary: e.target.value }))}
              maxLength={120}
            />
          </Field>
        </div>

        <div className="grid grid-cols-2 gap-3 max-sm:grid-cols-1">
          <Field label="Model (optional)" htmlFor="agent-model">
            <Input
              id="agent-model"
              placeholder={presetMeta.modelPlaceholder}
              value={form.model}
              onChange={(e) => setForm((f) => ({ ...f, model: e.target.value }))}
              maxLength={120}
            />
          </Field>

          <Field label="Timeout (minutes)" htmlFor="agent-timeout">
            <Input
              id="agent-timeout"
              type="number"
              min={1}
              max={MAX_AGENT_TIMEOUT_MINUTES}
              value={form.timeoutMinutes}
              onChange={(e) => setForm((f) => ({ ...f, timeoutMinutes: e.target.value }))}
            />
          </Field>
        </div>

        <Field label="Extra CLI arguments (optional)" htmlFor="agent-extra-args">
          <Textarea
            id="agent-extra-args"
            rows={2}
            placeholder="--max-turns 15"
            value={form.extraArgs}
            onChange={(e) => setForm((f) => ({ ...f, extraArgs: e.target.value }))}
            aria-invalid={!parsedArgs.ok}
            className="font-mono text-xs"
          />
          {parsedArgs.ok ? (
            <p className="mt-1 text-[11.5px] text-muted-foreground">
              Write them as on a command line. Quote a value that has spaces, for example{' '}
              <Mono className="text-[11px]">-c &apos;model=&quot;a b&quot;&apos;</Mono>. Warden never runs them through a
              shell.
            </p>
          ) : (
            <p className="mt-1 text-[11.5px] text-danger-text">{parsedArgs.error}</p>
          )}
        </Field>

        {commandArgs && (
          <div className="mb-3 grid gap-1.5 rounded-md border bg-subtle/40 px-3 py-2.5">
            <div className="text-xs font-medium text-muted-foreground">Command the worker runs</div>
            <Mono className="block text-[11.5px] break-all text-foreground">{formatArgs([commandBinary, ...commandArgs])}</Mono>
            {parsedArgs.ok && parsedArgs.args.length > 0 && (
              <div className="flex flex-wrap items-center gap-1">
                <span className="text-[11px] text-muted-foreground">
                  {parsedArgs.args.length} extra {parsedArgs.args.length === 1 ? 'argument' : 'arguments'}:
                </span>
                {parsedArgs.args.map((arg, i) => (
                  <Mono key={i} className="rounded border bg-card px-1.5 py-px text-[11px]">
                    {arg === '' ? '""' : arg}
                  </Mono>
                ))}
              </div>
            )}
            <p className="text-[11px] text-muted-foreground">The remediation prompt is sent on stdin.</p>
          </div>
        )}

        <div className="flex flex-wrap gap-4 pt-1">
          <label className="inline-flex cursor-pointer items-center gap-2 text-[13px]">
            <Checkbox
              checked={form.enabled}
              onCheckedChange={(v) => {
                const nextEnabled = v === true
                setForm((f) => ({ ...f, enabled: nextEnabled, isDefault: nextEnabled ? f.isDefault : false }))
              }}
            />
            Enabled
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2 text-[13px]">
            <Checkbox
              checked={form.isDefault}
              disabled={!form.enabled}
              onCheckedChange={(v) => setForm((f) => ({ ...f, isDefault: v === true }))}
            />
            Organization default
          </label>
        </div>
      </div>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={saving}>
          Cancel
        </Button>
        <Button type="submit" disabled={saving || !form.name.trim() || !form.binary.trim()}>
          {saving && <Spinner data-icon="inline-start" />}
          {saving ? 'Saving…' : mode === 'create' ? 'Add agent profile' : 'Save changes'}
        </Button>
      </DialogFooter>
    </form>
  )
}
