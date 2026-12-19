import { useEffect, useState, type ReactNode } from 'react'
import { Link, Navigate } from 'react-router'
import { toast } from 'sonner'
import { MoreHorizontalIcon, PlusIcon, SendIcon, Trash2Icon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { ListCard, Muted, Note, PageHeader, PaddedCard, Row, RowTitle } from '@/components/page'
import { AlertRuleDialog, AlertRuleRow } from '@/components/alert-rules'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ChannelIcon } from '@/components/channel-icon'
import { Tag } from '@/components/tags'
import { AddChannelDialog } from '@/pages/alerts/add-channel-dialog'
import { deleteAlertChannelApi, deleteAlertRuleApi, fetchAlertConfigApi, testAlertChannelApi } from '@/lib/api'
import { isAdmin, isMaintainerSomewhere } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { AlertChannel, AlertRule } from '@/types/domain'

export function AlertsPage() {
  const { me, projects, alertChannels, setAlertChannels } = useSession()
  const channels = alertChannels ?? []
  const [rules, setRules] = useState<AlertRule[]>([])
  // When the session already knows there are no channels, show onboarding right away and revalidate in the background.
  const [loading, setLoading] = useState(alertChannels?.length !== 0)
  const [addChannelOpen, setAddChannelOpen] = useState(false)
  const [ruleDialog, setRuleDialog] = useState<{ open: boolean; channelId?: string }>({ open: false })
  const [ruleToRemove, setRuleToRemove] = useState<AlertRule | null>(null)
  const [channelToRemove, setChannelToRemove] = useState<AlertChannel | null>(null)

  useEffect(() => {
    fetchAlertConfigApi()
      .then((data) => {
        setAlertChannels(data.channels)
        setRules(data.rules)
      })
      .catch((err) => toast.error(err instanceof Error ? err.message : 'Failed to load alert settings'))
      .finally(() => setLoading(false))
  }, [setAlertChannels])

  if (!isMaintainerSomewhere(me)) return <Navigate to="/vulnerabilities" replace />
  const admin = isAdmin(me)

  const channelById = (id: string) => channels.find((c) => c.id === id)
  const ruleCount = (channelId: string) => rules.filter((r) => r.channelId === channelId).length
  const defaultRules = rules.filter((r) => r.projectId === null)
  const overrides = projects
    .map((p) => ({ project: p, rules: rules.filter((r) => r.projectId === p.id) }))
    .filter((o) => o.rules.length > 0)

  const addRule = (rule: AlertRule) => {
    setRules((list) => [...list, rule])
    setRuleDialog({ open: false })
  }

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

  const removeRule = async (r: AlertRule) => {
    try {
      await deleteAlertRuleApi(r.id)
      setRules((list) => list.filter((x) => x.id !== r.id))
      toast.success('Rule removed')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove rule')
    }
  }

  const ruleRow = (r: AlertRule) => (
    <AlertRuleRow
      key={r.id}
      rule={r}
      channel={channelById(r.channelId)}
      onDelete={() => setRuleToRemove(r)}
    />
  )

  return (
    <>
      <PageHeader
        title="Alerts"
        sub="Send new vulnerabilities to Discord, routed per channel and per project."
        actions={
          channels.length > 0 && (
            <>
              <Button variant="outline" size="lg" onClick={() => setRuleDialog({ open: true })}>
                New rule
              </Button>
              {admin && (
                <Button size="lg" onClick={() => setAddChannelOpen(true)}>
                  <PlusIcon data-icon="inline-start" />
                  Add channel
                </Button>
              )}
            </>
          )
        }
      />

      {loading ? (
        <ListCard>
          {[0, 1].map((i) => (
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
        <>
          <Note>
            A channel only receives what a rule sends to it. <b>Default rules</b> apply to every project;{' '}
            a project with <b>its own rules</b> uses only those. On a project's first inventory, a single summary is sent
            instead of every historical finding.
          </Note>

          <Section title="Channels" count={channels.length}>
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
                      <Tag>
                        {count} {count === 1 ? 'rule' : 'rules'}
                      </Tag>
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
                        <DropdownMenuItem onSelect={() => setRuleDialog({ open: true, channelId: c.id })}>
                          <PlusIcon />
                          Add rule for this channel
                        </DropdownMenuItem>
                        {admin && (
                          <>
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
          </Section>

          <Section title="Default rules" sub="Apply to every project that has no rules of its own.">
            {defaultRules.length > 0 ? (
              <ListCard>{defaultRules.map(ruleRow)}</ListCard>
            ) : (
              <EmptyHint>
                No default rules: projects without their own rules receive no alerts.{' '}
                <button type="button" className="text-primary hover:underline" onClick={() => setRuleDialog({ open: true })}>
                  Add a default rule
                </button>
              </EmptyHint>
            )}
          </Section>

          <Section title="Project rules" sub="These projects ignore the default rules.">
            {overrides.length > 0 ? (
              <div className="grid gap-2.5">
                {overrides.map(({ project: p, rules: projectRules }) => (
                  <ListCard key={p.id}>
                    <div className="flex items-center gap-2 bg-subtle/60 px-4 py-2">
                      <Link to={`/projects/${p.id}/settings`} className="text-[13px] font-semibold hover:underline">
                        {p.name}
                      </Link>
                    </div>
                    {projectRules.map(ruleRow)}
                  </ListCard>
                ))}
              </div>
            ) : (
              <EmptyHint>No project-specific rules. Create one here or from a project's Settings tab.</EmptyHint>
            )}
          </Section>
        </>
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
        onCreated={addRule}
      />
      {ruleToRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setRuleToRemove(null)}
          title="Remove this rule?"
          description={`#${channelById(ruleToRemove.channelId)?.name ?? 'unknown'} stops receiving the alerts this rule sends.`}
          confirmLabel="Remove rule"
          onConfirm={() => removeRule(ruleToRemove)}
        />
      )}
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

function Section({ title, sub, count, children }: { title: string; sub?: string; count?: number; children: ReactNode }) {
  return (
    <section className="mt-5.5">
      <div className="mb-2 flex flex-wrap items-baseline gap-x-2">
        <h2 className="text-sm font-semibold">{title}</h2>
        {count !== undefined && <span className="text-xs text-muted-foreground">{count}</span>}
        {sub && <span className="text-xs text-muted-foreground">· {sub}</span>}
      </div>
      {children}
    </section>
  )
}

function EmptyHint({ children }: { children: ReactNode }) {
  return <p className="rounded-md border border-dashed px-3 py-4 text-center text-[13px] text-muted-foreground">{children}</p>
}
