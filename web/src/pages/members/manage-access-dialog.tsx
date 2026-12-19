import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Trash2Icon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Spinner } from '@/components/ui/spinner'
import { ListCard, Row, Section } from '@/components/page'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { RoleScopeFields, type RoleScope } from '@/pages/members/role-scope-fields'
import { deleteMemberRoleApi, upsertMemberRoleApi } from '@/lib/api'
import { ROLE_LABEL, roleScopeLabel } from '@/lib/domain'
import type { RoleAssignment, User } from '@/types/domain'

const DEFAULT_ACCESS: RoleScope = { role: 'maintainer', scopeType: 'organization', scopeId: '' }

export function ManageAccessDialog({
  member,
  onClose,
  groups,
  projects,
  onChanged,
}: {
  member: User | null
  onClose: () => void
  groups: { id: string; name: string }[]
  projects: { id: string; name: string }[]
  onChanged: () => Promise<void>
}) {
  const [access, setAccess] = useState<RoleScope>(DEFAULT_ACCESS)
  const [submitting, setSubmitting] = useState(false)
  const [roleToRemove, setRoleToRemove] = useState<RoleAssignment | null>(null)

  const close = () => {
    setAccess(DEFAULT_ACCESS)
    onClose()
  }

  const addRole = async (e: FormEvent) => {
    e.preventDefault()
    if (!member) return
    setSubmitting(true)
    try {
      await upsertMemberRoleApi(member.id, {
        role: access.role,
        scopeType: access.scopeType,
        scopeId: access.scopeType === 'organization' ? undefined : access.scopeId,
      })
      toast.success('Role saved')
      setAccess(DEFAULT_ACCESS)
      await onChanged()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to add role')
    } finally {
      setSubmitting(false)
    }
  }

  const removeRole = async (r: RoleAssignment) => {
    if (!member || !r.assignmentId) return
    try {
      await deleteMemberRoleApi(member.id, r.assignmentId)
      toast.success('Role removed')
      await onChanged()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove role')
    }
  }

  return (
    <Dialog open={member !== null} onOpenChange={(open) => !open && close()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-md">
        {member && (
          <>
            <DialogHeader>
              <DialogTitle>Manage access for {member.name}</DialogTitle>
              <DialogDescription>{member.email}</DialogDescription>
            </DialogHeader>

            <Section className="mt-0" title="Current roles">
              <ListCard>
                {member.roles.map((r, i) => {
                  const last = member.roles.length === 1
                  return (
                    <Row key={r.assignmentId ?? i} className="py-2">
                      <div className="min-w-0 flex-1 text-[13px]">
                        <span className="font-medium">{ROLE_LABEL[r.role]}</span>
                        <span className="text-muted-foreground"> · {roleScopeLabel(r)}</span>
                      </div>
                      {r.assignmentId && (
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          aria-label={`Remove ${ROLE_LABEL[r.role]} role`}
                          title={last ? 'A member needs at least one role. Remove the member instead.' : 'Remove role'}
                          disabled={last}
                          onClick={() => setRoleToRemove(r)}
                        >
                          <Trash2Icon />
                        </Button>
                      )}
                    </Row>
                  )
                })}
              </ListCard>
            </Section>

            <Section className="mt-1" title="Add role">
              <form onSubmit={addRole} className="flex flex-col gap-3">
                <RoleScopeFields value={access} onChange={setAccess} groups={groups} projects={projects} />
                <div className="flex justify-end">
                  <Button type="submit" disabled={submitting || (access.scopeType !== 'organization' && !access.scopeId)}>
                    {submitting && <Spinner data-icon="inline-start" />}
                    Add role
                  </Button>
                </div>
              </form>
            </Section>
          </>
        )}
      </DialogContent>
      {member && roleToRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setRoleToRemove(null)}
          title="Remove this role?"
          description={`${member.name} loses ${ROLE_LABEL[roleToRemove.role]} access on ${roleScopeLabel(roleToRemove)}.`}
          confirmLabel="Remove role"
          onConfirm={() => removeRole(roleToRemove)}
        />
      )}
    </Dialog>
  )
}
