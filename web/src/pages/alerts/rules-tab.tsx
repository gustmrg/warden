import { useState, type Dispatch, type ReactNode, type SetStateAction } from 'react'
import { Link, useSearchParams } from 'react-router'
import { toast } from 'sonner'
import { PlusIcon, XIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { LinkButton, ListCard, Section, TabToolbar } from '@/components/page'
import { AlertRuleRow, EditAlertRuleDialog } from '@/components/alert-rules'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Tag } from '@/components/tags'
import { deleteAlertRuleApi } from '@/lib/api'
import { hasRole, isAdmin } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { AlertChannel, AlertRule, Project } from '@/types/domain'

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

export function RulesTab({
  channels,
  rules,
  setRules,
  projects,
  onNewRule,
}: {
  channels: AlertChannel[]
  rules: AlertRule[]
  setRules: Dispatch<SetStateAction<AlertRule[]>>
  projects: Project[]
  onNewRule: () => void
}) {
  const { me } = useSession()
  const admin = isAdmin(me)
  const [searchParams, setSearchParams] = useSearchParams()
  const [ruleToRemove, setRuleToRemove] = useState<AlertRule | null>(null)
  const [ruleToEdit, setRuleToEdit] = useState<AlertRule | null>(null)

  const channelById = (id: string) => channels.find((c) => c.id === id)
  const filterChannel = channelById(searchParams.get('channel') ?? '')
  const visible = filterChannel ? rules.filter((r) => r.channelId === filterChannel.id) : rules

  const defaultRules = rules.filter((r) => r.projectId === null)
  const projectsWithOwnRules = new Set(rules.flatMap((r) => (r.projectId ? [r.projectId] : [])))
  const followingDefaults = projects.filter((p) => !projectsWithOwnRules.has(p.id)).length
  const withOwnRules = projects.length - followingDefaults

  const visibleDefaults = visible.filter((r) => r.projectId === null)
  const overrides = projects
    .map((p) => ({ project: p, rules: visible.filter((r) => r.projectId === p.id) }))
    .filter((o) => o.rules.length > 0)

  const canManage = (r: AlertRule) => {
    if (r.projectId === null) return admin
    const project = projects.find((p) => p.id === r.projectId)
    return project ? hasRole(me, project, 'maintainer') : admin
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
      onEdit={canManage(r) ? () => setRuleToEdit(r) : undefined}
      onRemove={canManage(r) ? () => setRuleToRemove(r) : undefined}
    />
  )

  return (
    <>
      <TabToolbar
        action={
          <Button size="lg" onClick={onNewRule}>
            <PlusIcon data-icon="inline-start" />
            New rule
          </Button>
        }
      >
        {plural(followingDefaults, 'project follows', 'projects follow')} the defaults ·{' '}
        {withOwnRules} {withOwnRules === 1 ? 'has its' : 'have their'} own rules
        {defaultRules.length === 0 && followingDefaults > 0 && (
          <span className="font-medium text-warn-text"> · {plural(followingDefaults, 'sends', 'send')} no alerts</span>
        )}
      </TabToolbar>

      {filterChannel && (
        <div className="mb-1 flex items-center gap-2">
          <Tag className="inline-flex items-center gap-1 py-1 pr-1">
            Channel: #{filterChannel.name}
            <button
              type="button"
              aria-label="Clear channel filter"
              className="rounded p-0.5 hover:bg-hover"
              onClick={() => setSearchParams({}, { replace: true })}
            >
              <XIcon className="size-3" />
            </button>
          </Tag>
          {visible.length === 0 && <span className="text-[13px] text-muted-foreground">No rules send to this channel.</span>}
        </div>
      )}

      {(!filterChannel || visibleDefaults.length > 0) && (
        <Section className="mt-2" title="Organization defaults" description="Apply to every project that has no rules of its own.">
          {visibleDefaults.length > 0 ? (
            <ListCard>{visibleDefaults.map(ruleRow)}</ListCard>
          ) : (
            <EmptyHint>
              No default rules: projects without their own rules send no alerts.
              {admin && (
                <>
                  {' '}
                  <LinkButton onClick={onNewRule}>Add a default rule</LinkButton>
                </>
              )}
            </EmptyHint>
          )}
        </Section>
      )}

      {(!filterChannel || overrides.length > 0) && (
        <Section title="Project overrides" description="A project with its own rules ignores the organization defaults.">
          {overrides.length > 0 ? (
            <div className="grid gap-2.5">
              {overrides.map(({ project: p, rules: projectRules }) => (
                <ListCard key={p.id}>
                  <div className="flex flex-wrap items-center gap-2 bg-subtle/60 px-4 py-2">
                    <Link to={`/projects/${p.id}/settings`} className="text-[13px] font-semibold hover:underline">
                      {p.name}
                    </Link>
                    {defaultRules.length > 0 && <Tag tone="muted">Replaces defaults</Tag>}
                  </div>
                  {projectRules.map(ruleRow)}
                </ListCard>
              ))}
            </div>
          ) : (
            <EmptyHint>No project overrides. Create one here or from a project's Settings tab.</EmptyHint>
          )}
        </Section>
      )}

      <EditAlertRuleDialog
        rule={ruleToEdit}
        scopeLabel={
          ruleToEdit?.projectId
            ? (projects.find((p) => p.id === ruleToEdit.projectId)?.name ?? 'this project')
            : 'all projects (organization default)'
        }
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
          description={`#${channelById(ruleToRemove.channelId)?.name ?? 'unknown'} stops receiving the alerts this rule sends.`}
          confirmLabel="Remove rule"
          onConfirm={() => removeRule(ruleToRemove)}
        />
      )}
    </>
  )
}

function EmptyHint({ children }: { children: ReactNode }) {
  return <p className="rounded-md border border-dashed px-3 py-4 text-center text-[13px] text-muted-foreground">{children}</p>
}
