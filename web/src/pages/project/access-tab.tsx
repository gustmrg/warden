import { useCallback, useEffect, useState, type FormEvent } from 'react'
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
import { Empty, Field, ListCard, Muted, Row, RowSide, RowTitle } from '@/components/page'
import { Tag } from '@/components/tags'
import { addProjectMemberApi, fetchProjectMembersApi } from '@/lib/api'
import { ROLE_LABEL, hasRole } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Project, ProjectMember } from '@/types/domain'

const SCOPE_ORIGIN: Record<ProjectMember['scopeType'], string> = {
  organization: 'inherited from organization',
  group: 'inherited from group',
  project: 'direct on project',
}

export function AccessTab({ project }: { project: Project }) {
  const { me } = useSession()
  const [members, setMembers] = useState<ProjectMember[]>([])
  const [loading, setLoading] = useState(true)
  const [open, setOpen] = useState(false)
  const [email, setEmail] = useState('')
  const [role, setRole] = useState<'maintainer' | 'reader'>('reader')
  const [submitting, setSubmitting] = useState(false)

  const canManage = hasRole(me, project, 'maintainer')

  const load = useCallback(async () => {
    try {
      const list = await fetchProjectMembersApi(project.id)
      setMembers(list)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load project access')
    } finally {
      setLoading(false)
    }
  }, [project.id])

  useEffect(() => {
    void load()
  }, [load])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    try {
      await addProjectMemberApi(project.id, { email: email.trim(), role })
      toast.success('Project access granted')
      setEmail('')
      setRole('reader')
      setOpen(false)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to add member')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <>
      <ListCard>
        {loading ? (
          <Empty>Loading members…</Empty>
        ) : members.length ? (
          members.map((m) => (
            <Row key={m.userId}>
              <div className="min-w-0 flex-1">
                <RowTitle>{m.name}</RowTitle>
                <Muted>{m.email}</Muted>
              </div>
              <RowSide>
                <Tag>{ROLE_LABEL[m.role]}</Tag>
                <div>{SCOPE_ORIGIN[m.scopeType]}</div>
              </RowSide>
            </Row>
          ))
        ) : (
          <Empty>No members have access to this project.</Empty>
        )}
      </ListCard>

      {canManage && (
        <Button variant="outline" size="lg" className="mt-3" onClick={() => setOpen(true)}>
          Add member to this project
        </Button>
      )}

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Add member to {project.name}</DialogTitle>
            <DialogDescription>Grant direct reader or maintainer access to this project.</DialogDescription>
          </DialogHeader>
          <form onSubmit={submit} className="flex flex-col gap-3">
            <Field label="Email">
              <Input
                type="email"
                required
                placeholder="name@company.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </Field>
            <Field label="Role">
              <Select value={role} onValueChange={(v) => setRole(v as 'maintainer' | 'reader')}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="reader">Reader</SelectItem>
                  <SelectItem value="maintainer">Maintainer</SelectItem>
                </SelectContent>
              </Select>
            </Field>
            <DialogFooter className="mt-2">
              <Button type="button" variant="outline" onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={submitting || !email.trim()}>
                {submitting ? 'Saving…' : 'Grant access'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}
