import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Navigate } from 'react-router'
import { PlusIcon, Trash2Icon, XIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Chips, Empty, Field, ListCard, Muted, PageHeader, Row, RowTitle, SectionTitle } from '@/components/page'
import { UserAvatar } from '@/components/layout/user-avatar'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Tag } from '@/components/tags'
import {
  deleteMemberApi,
  deleteMemberRoleApi,
  fetchMembersApi,
  inviteMemberApi,
  upsertMemberRoleApi,
} from '@/lib/api'
import { ROLE_LABEL, isAdmin, roleScopeLabel, userScopeSummary } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Role, RoleAssignment, User } from '@/types/domain'

const ROLES_HELP: [string, string][] = [
  ['Admin', 'Organization-wide only. Manages members, alert channels, default SLA policies, and integrations.'],
  ['Maintainer', 'Creates and configures projects, sets alert rules, accepts risk with expiration, and triages findings.'],
  ['Reader', 'Views the queue and projects they have access to.'],
]

export function MembersPage() {
  const { me, groups, projects } = useSession()
  const [members, setMembers] = useState<User[]>([])
  const [loading, setLoading] = useState(true)
  const [inviteOpen, setInviteOpen] = useState(false)
  const [roleTarget, setRoleTarget] = useState<User | null>(null)
  const [memberToRemove, setMemberToRemove] = useState<User | null>(null)
  const [roleToRemove, setRoleToRemove] = useState<{ member: User; role: RoleAssignment } | null>(null)

  const load = useCallback(async () => {
    try {
      const list = await fetchMembersApi()
      setMembers(list)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load members')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (isAdmin(me)) {
      void load()
    }
  }, [me, load])

  if (!isAdmin(me)) return <Navigate to="/vulnerabilities" replace />

  const handleDeleteMember = async (u: User) => {
    try {
      await deleteMemberApi(u.id)
      toast.success(`${u.email} removed`)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove member')
    }
  }

  const handleDeleteRole = async (userId: string, roleId: string) => {
    try {
      await deleteMemberRoleApi(userId, roleId)
      toast.success('Role removed')
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove role')
    }
  }

  return (
    <>
      <PageHeader
        title="Members"
        sub="Pre-register corporate emails or manage roles. Invited users sign in with Google SSO."
        actions={
          <Button size="lg" onClick={() => setInviteOpen(true)}>
            <PlusIcon className="size-4" />
            Invite member
          </Button>
        }
      />

      <ListCard>
        {loading ? (
          <Empty>Loading members…</Empty>
        ) : members.length ? (
          members.map((u) => (
            <Row key={u.id}>
              <UserAvatar initials={u.initials} role={userScopeSummary(u).role} />
              <div className="min-w-0 flex-1">
                <RowTitle>
                  {u.name}
                  {!u.lastLoginAt && (
                    <span className="ml-2 text-xs font-normal text-muted-foreground">(invited · pending login)</span>
                  )}
                </RowTitle>
                <Muted>{u.email}</Muted>
              </div>
              <Chips className="justify-end">
                {u.roles.map((r, i) => (
                  <Tag key={r.assignmentId ?? i} className="inline-flex items-center gap-1">
                    <span>
                      {ROLE_LABEL[r.role]} · {roleScopeLabel(r)}
                    </span>
                    {r.assignmentId && u.roles.length > 1 && (
                      <button
                        type="button"
                        className="ml-0.5 rounded hover:text-destructive"
                        title="Remove role"
                        onClick={() => setRoleToRemove({ member: u, role: r })}
                      >
                        <XIcon className="size-3" />
                      </button>
                    )}
                  </Tag>
                ))}
                <Button variant="ghost" size="sm" onClick={() => setRoleTarget(u)}>
                  + Role
                </Button>
                {u.id !== me.id && (
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    title="Remove member"
                    onClick={() => setMemberToRemove(u)}
                  >
                    <Trash2Icon className="size-3.5 text-muted-foreground hover:text-destructive" />
                  </Button>
                )}
              </Chips>
            </Row>
          ))
        ) : (
          <Empty>No members found.</Empty>
        )}
      </ListCard>

      <SectionTitle>Roles</SectionTitle>
      <ListCard>
        {ROLES_HELP.map(([title, text]) => (
          <Row key={title}>
            <div className="min-w-0 flex-1">
              <RowTitle>{title}</RowTitle>
              <Muted>{text}</Muted>
            </div>
          </Row>
        ))}
      </ListCard>

      <InviteMemberDialog
        open={inviteOpen}
        onOpenChange={setInviteOpen}
        groups={groups}
        projects={projects}
        onInvited={load}
      />

      {roleTarget && (
        <AddRoleDialog
          member={roleTarget}
          onClose={() => setRoleTarget(null)}
          groups={groups}
          projects={projects}
          onSaved={load}
        />
      )}

      {memberToRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setMemberToRemove(null)}
          title={`Remove ${memberToRemove.name}?`}
          description={`${memberToRemove.email} loses access to Warden right away. You can invite them again later.`}
          confirmLabel="Remove member"
          onConfirm={() => handleDeleteMember(memberToRemove)}
        />
      )}
      {roleToRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setRoleToRemove(null)}
          title="Remove this role?"
          description={`${roleToRemove.member.name} loses ${ROLE_LABEL[roleToRemove.role.role]} access on ${roleScopeLabel(roleToRemove.role)}.`}
          confirmLabel="Remove role"
          onConfirm={() => handleDeleteRole(roleToRemove.member.id, roleToRemove.role.assignmentId!)}
        />
      )}
    </>
  )
}

function InviteMemberDialog({
  open,
  onOpenChange,
  groups,
  projects,
  onInvited,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  groups: { id: string; name: string }[]
  projects: { id: string; name: string }[]
  onInvited: () => Promise<void>
}) {
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [role, setRole] = useState<Role>('reader')
  const [scopeType, setScopeType] = useState<'organization' | 'group' | 'project'>('organization')
  const [scopeId, setScopeId] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const effectiveScopeType = role === 'admin' ? 'organization' : scopeType

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    try {
      await inviteMemberApi({
        email: email.trim(),
        name: name.trim() || undefined,
        role,
        scopeType: effectiveScopeType,
        scopeId: effectiveScopeType === 'organization' ? undefined : scopeId,
      })
      toast.success('Member invited')
      setEmail('')
      setName('')
      setRole('reader')
      setScopeType('organization')
      setScopeId('')
      onOpenChange(false)
      await onInvited()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to invite member')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Invite member</DialogTitle>
          <DialogDescription>
            The user will automatically get this access when they sign in with Google using the invited email.
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="flex flex-col gap-3">
          <Field label="Corporate email">
            <Input
              type="email"
              required
              placeholder="name@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </Field>
          <Field label="Name (optional)">
            <Input placeholder="Full name" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Role">
              <Select value={role} onValueChange={(v) => setRole(v as Role)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="admin">Admin</SelectItem>
                  <SelectItem value="maintainer">Maintainer</SelectItem>
                  <SelectItem value="reader">Reader</SelectItem>
                </SelectContent>
              </Select>
            </Field>
            <Field label="Scope">
              <Select
                value={effectiveScopeType}
                disabled={role === 'admin'}
                onValueChange={(v) => {
                  setScopeType(v as 'organization' | 'group' | 'project')
                  setScopeId('')
                }}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="organization">Organization</SelectItem>
                  <SelectItem value="group">Group</SelectItem>
                  <SelectItem value="project">Project</SelectItem>
                </SelectContent>
              </Select>
            </Field>
          </div>

          {effectiveScopeType === 'group' && (
            <Field label="Client group">
              <Select value={scopeId} onValueChange={setScopeId}>
                <SelectTrigger>
                  <SelectValue placeholder="Select group" />
                </SelectTrigger>
                <SelectContent>
                  {groups.map((g) => (
                    <SelectItem key={g.id} value={g.id}>
                      {g.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}

          {effectiveScopeType === 'project' && (
            <Field label="Project">
              <Select value={scopeId} onValueChange={setScopeId}>
                <SelectTrigger>
                  <SelectValue placeholder="Select project" />
                </SelectTrigger>
                <SelectContent>
                  {projects.map((p) => (
                    <SelectItem key={p.id} value={p.id}>
                      {p.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}

          <DialogFooter className="mt-2">
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              disabled={submitting || !email.trim() || (effectiveScopeType !== 'organization' && !scopeId)}
            >
              {submitting ? 'Inviting…' : 'Invite'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function AddRoleDialog({
  member,
  onClose,
  groups,
  projects,
  onSaved,
}: {
  member: User
  onClose: () => void
  groups: { id: string; name: string }[]
  projects: { id: string; name: string }[]
  onSaved: () => Promise<void>
}) {
  const [role, setRole] = useState<Role>('maintainer')
  const [scopeType, setScopeType] = useState<'organization' | 'group' | 'project'>('organization')
  const [scopeId, setScopeId] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const effectiveScopeType = role === 'admin' ? 'organization' : scopeType

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    try {
      await upsertMemberRoleApi(member.id, {
        role,
        scopeType: effectiveScopeType,
        scopeId: effectiveScopeType === 'organization' ? undefined : scopeId,
      })
      toast.success('Role updated')
      onClose()
      await onSaved()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update role')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Assign role to {member.name}</DialogTitle>
          <DialogDescription>{member.email}</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="flex flex-col gap-3">
          <div className="grid grid-cols-2 gap-3">
            <Field label="Role">
              <Select value={role} onValueChange={(v) => setRole(v as Role)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="admin">Admin</SelectItem>
                  <SelectItem value="maintainer">Maintainer</SelectItem>
                  <SelectItem value="reader">Reader</SelectItem>
                </SelectContent>
              </Select>
            </Field>
            <Field label="Scope">
              <Select
                value={effectiveScopeType}
                disabled={role === 'admin'}
                onValueChange={(v) => {
                  setScopeType(v as 'organization' | 'group' | 'project')
                  setScopeId('')
                }}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="organization">Organization</SelectItem>
                  <SelectItem value="group">Group</SelectItem>
                  <SelectItem value="project">Project</SelectItem>
                </SelectContent>
              </Select>
            </Field>
          </div>

          {effectiveScopeType === 'group' && (
            <Field label="Client group">
              <Select value={scopeId} onValueChange={setScopeId}>
                <SelectTrigger>
                  <SelectValue placeholder="Select group" />
                </SelectTrigger>
                <SelectContent>
                  {groups.map((g) => (
                    <SelectItem key={g.id} value={g.id}>
                      {g.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}

          {effectiveScopeType === 'project' && (
            <Field label="Project">
              <Select value={scopeId} onValueChange={setScopeId}>
                <SelectTrigger>
                  <SelectValue placeholder="Select project" />
                </SelectTrigger>
                <SelectContent>
                  {projects.map((p) => (
                    <SelectItem key={p.id} value={p.id}>
                      {p.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}

          <DialogFooter className="mt-2">
            <Button type="button" variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={submitting || (effectiveScopeType !== 'organization' && !scopeId)}>
              {submitting ? 'Saving…' : 'Save role'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
