import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Field } from '@/components/page'
import { RoleScopeFields, type RoleScope } from '@/pages/members/role-scope-fields'
import { inviteMemberApi } from '@/lib/api'

const DEFAULT_ACCESS: RoleScope = { role: 'reader', scopeType: 'organization', scopeId: '' }

export function InviteMemberDialog({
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
  const [access, setAccess] = useState<RoleScope>(DEFAULT_ACCESS)
  const [submitting, setSubmitting] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    try {
      await inviteMemberApi({
        email: email.trim(),
        name: name.trim() || undefined,
        role: access.role,
        scopeType: access.scopeType,
        scopeId: access.scopeType === 'organization' ? undefined : access.scopeId,
      })
      toast.success('Member invited')
      setEmail('')
      setName('')
      setAccess(DEFAULT_ACCESS)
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
          <Field label="Corporate email" className="mb-0">
            <Input
              type="email"
              required
              placeholder="name@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </Field>
          <Field label="Name (optional)" className="mb-0">
            <Input placeholder="Full name" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <RoleScopeFields value={access} onChange={setAccess} groups={groups} projects={projects} />

          <DialogFooter className="mt-2">
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              disabled={submitting || !email.trim() || (access.scopeType !== 'organization' && !access.scopeId)}
            >
              {submitting && <Spinner data-icon="inline-start" />}
              {submitting ? 'Inviting…' : 'Invite'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
