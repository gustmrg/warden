import { useCallback, useEffect, useState } from 'react'
import { Navigate } from 'react-router'
import { MoreHorizontalIcon, PlusIcon, ShieldIcon, Trash2Icon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Chips, Empty, ListCard, Muted, PageHeader, Row, RowTitle, SkeletonRows } from '@/components/page'
import { UserAvatar } from '@/components/layout/user-avatar'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Tag } from '@/components/tags'
import { InviteMemberDialog } from '@/pages/members/invite-member-dialog'
import { ManageAccessDialog } from '@/pages/members/manage-access-dialog'
import { deleteMemberApi, fetchMembersApi } from '@/lib/api'
import { ROLE_LABEL, isAdmin, roleScopeLabel, userScopeSummary } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { User } from '@/types/domain'

export function MembersPage() {
  const { me, groups, projects } = useSession()
  const [members, setMembers] = useState<User[]>([])
  const [loading, setLoading] = useState(true)
  const [inviteOpen, setInviteOpen] = useState(false)
  const [managingId, setManagingId] = useState<string | null>(null)
  const [memberToRemove, setMemberToRemove] = useState<User | null>(null)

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

  const removeMember = async (u: User) => {
    try {
      await deleteMemberApi(u.id)
      toast.success(`${u.email} removed`)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove member')
    }
  }

  return (
    <>
      <PageHeader
        title="Members"
        sub="Pre-register corporate emails and manage access. Invited users sign in with Google SSO."
        actions={
          <Button size="lg" onClick={() => setInviteOpen(true)}>
            <PlusIcon data-icon="inline-start" />
            Invite member
          </Button>
        }
      />

      {loading ? (
        <SkeletonRows leading />
      ) : (
        <ListCard>
          {members.length ? (
            members.map((u) => (
              <Row key={u.id}>
                <UserAvatar initials={u.initials} role={userScopeSummary(u).role} />
                <div className="min-w-0 flex-1">
                  <RowTitle>{u.name}</RowTitle>
                  <Muted>{u.email}</Muted>
                </div>
                <Chips className="justify-end max-md:basis-full max-md:justify-start">
                  {u.roles.map((r, i) => (
                    <Tag key={r.assignmentId ?? i}>
                      {ROLE_LABEL[r.role]} · {roleScopeLabel(r)}
                    </Tag>
                  ))}
                </Chips>
                <span className="w-36 text-right text-xs text-muted-foreground max-md:w-auto max-md:text-left">
                  {u.lastLoginAt ? 'Active' : 'Invited · pending sign-in'}
                </span>
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button variant="ghost" size="icon-sm" aria-label={`Actions for ${u.name}`} className="max-md:ml-auto">
                      <MoreHorizontalIcon />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    <DropdownMenuItem onSelect={() => setManagingId(u.id)}>
                      <ShieldIcon />
                      Manage access
                    </DropdownMenuItem>
                    {u.id !== me.id && (
                      <>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem variant="destructive" onSelect={() => setMemberToRemove(u)}>
                          <Trash2Icon />
                          Remove member
                        </DropdownMenuItem>
                      </>
                    )}
                  </DropdownMenuContent>
                </DropdownMenu>
              </Row>
            ))
          ) : (
            <Empty>No members found.</Empty>
          )}
        </ListCard>
      )}

      <InviteMemberDialog
        open={inviteOpen}
        onOpenChange={setInviteOpen}
        groups={groups}
        projects={projects}
        onInvited={load}
      />
      <ManageAccessDialog
        member={members.find((m) => m.id === managingId) ?? null}
        onClose={() => setManagingId(null)}
        groups={groups}
        projects={projects}
        onChanged={load}
      />
      {memberToRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setMemberToRemove(null)}
          title={`Remove ${memberToRemove.name}?`}
          description={`${memberToRemove.email} loses access to Warden right away. You can invite them again later.`}
          confirmLabel="Remove member"
          onConfirm={() => removeMember(memberToRemove)}
        />
      )}
    </>
  )
}
