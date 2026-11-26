import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { PencilIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Empty, Field, ListCard, Mono, Muted, Note, PaddedCard, Row, RowSide, RowTitle, SectionTitle } from '@/components/page'
import { Tag } from '@/components/tags'
import {
  createGitCredentialApi,
  deleteGitCredentialApi,
  fetchGitCredentialsApi,
  updateGitCredentialApi,
} from '@/lib/api'
import { formatDate } from '@/lib/dates'
import { isAdmin } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { GitCredential } from '@/types/domain'

export function GitCredentialsSection() {
  const { me } = useSession()
  const admin = isAdmin(me)
  const [credentials, setCredentials] = useState<GitCredential[]>([])
  const [encryptionConfigured, setEncryptionConfigured] = useState(true)
  const [globalTokenConfigured, setGlobalTokenConfigured] = useState(false)
  const [loading, setLoading] = useState(true)

  const [name, setName] = useState('')
  const [token, setToken] = useState('')
  const [creating, setCreating] = useState(false)

  const [editing, setEditing] = useState<GitCredential | null>(null)
  const [editName, setEditName] = useState('')
  const [editToken, setEditToken] = useState('')
  const [savingEdit, setSavingEdit] = useState(false)

  const [deletingId, setDeletingId] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const res = await fetchGitCredentialsApi()
      setCredentials(res.credentials)
      setEncryptionConfigured(res.encryptionConfigured)
      setGlobalTokenConfigured(res.globalTokenConfigured)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load Git credentials')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!admin) return
    void load()
  }, [admin, load])

  if (!admin) return null

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim() || !token.trim()) return
    setCreating(true)
    try {
      await createGitCredentialApi({ name: name.trim(), provider: 'github', token: token.trim() })
      setName('')
      setToken('')
      toast.success('Git credential saved')
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save Git credential')
    } finally {
      setCreating(false)
    }
  }

  const openEdit = (c: GitCredential) => {
    setEditing(c)
    setEditName(c.name)
    setEditToken('')
  }

  const handleSaveEdit = async (e: FormEvent) => {
    e.preventDefault()
    if (!editing || !editName.trim()) return
    setSavingEdit(true)
    try {
      await updateGitCredentialApi(editing.id, {
        name: editName.trim(),
        ...(editToken.trim() ? { token: editToken.trim() } : {}),
      })
      setEditing(null)
      toast.success(editToken.trim() ? 'Credential updated and token rotated' : 'Credential renamed')
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update credential')
    } finally {
      setSavingEdit(false)
    }
  }

  const handleDelete = async (c: GitCredential) => {
    setDeletingId(c.id)
    try {
      await deleteGitCredentialApi(c.id)
      toast.success(`Credential "${c.name}" removed`)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove credential')
    } finally {
      setDeletingId(null)
    }
  }

  return (
    <>
      <SectionTitle>Git credentials</SectionTitle>
      <PaddedCard>
        <p className="mb-3 text-[13px] text-muted-foreground">
          Reusable read-only GitHub tokens for pull-mode projects. Store one credential per organization and assign it
          under <b>Project → Settings</b>; rotating a token here updates every linked project. Tokens are encrypted at
          rest and only sent to <Mono>github.com</Mono>.
          {globalTokenConfigured && (
            <>
              {' '}
              Projects without a credential fall back to the server&apos;s global <Mono>GITHUB_TOKEN</Mono>.
            </>
          )}
        </p>

        {!encryptionConfigured && (
          <Note tone="warn">
            <Mono>ENCRYPTION_KEY</Mono> is not configured on the server. Set it before storing Git credentials.
          </Note>
        )}

        <form onSubmit={handleCreate} className="flex flex-wrap items-end gap-2.5">
          <Field label="Name" className="mb-0 min-w-48 flex-1">
            <Input
              placeholder="e.g. Acme Corp GitHub"
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={80}
              disabled={!encryptionConfigured}
            />
          </Field>
          <Field label="GitHub token (read-only Contents)" className="mb-0 min-w-56 flex-1">
            <Input
              type="password"
              placeholder="github_pat_… or ghp_…"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              autoComplete="new-password"
              disabled={!encryptionConfigured}
            />
          </Field>
          <Button type="submit" disabled={!encryptionConfigured || creating || !name.trim() || !token.trim()}>
            {creating ? <Spinner data-icon="inline-start" /> : <PlusIcon className="size-4" />}
            {creating ? 'Saving…' : 'Add credential'}
          </Button>
        </form>
      </PaddedCard>

      <ListCard className="mt-3">
        {loading ? (
          <Empty>Loading credentials…</Empty>
        ) : credentials.length ? (
          credentials.map((c) => (
            <Row key={c.id}>
              <div className="min-w-0 flex-1">
                <RowTitle>
                  {c.name} <Mono className="ml-1.5 text-xs text-muted-foreground">{c.tokenHint}</Mono>
                </RowTitle>
                <Muted>
                  GitHub · Updated {formatDate(c.updatedAt)}
                </Muted>
              </div>
              <RowSide>
                <Tag>
                  {c.projectCount === 0
                    ? 'Unused'
                    : `${c.projectCount} ${c.projectCount === 1 ? 'project' : 'projects'}`}
                </Tag>
                <Button variant="ghost" size="sm" onClick={() => openEdit(c)}>
                  <PencilIcon className="size-3.5" />
                  Edit
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={c.projectCount > 0 || deletingId === c.id}
                  title={c.projectCount > 0 ? 'Unlink this credential from all projects before removing it' : undefined}
                  onClick={() => void handleDelete(c)}
                >
                  <Trash2Icon className="size-3.5" />
                  Remove
                </Button>
              </RowSide>
            </Row>
          ))
        ) : (
          <Empty>No Git credentials saved yet.</Empty>
        )}
      </ListCard>

      <Dialog open={editing !== null} onOpenChange={(open) => !open && setEditing(null)}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={handleSaveEdit} className="grid gap-4">
            <DialogHeader>
              <DialogTitle>Edit Git credential</DialogTitle>
              <DialogDescription className="text-[12.5px]">
                Rename the credential or paste a new token to rotate it across all linked projects.
              </DialogDescription>
            </DialogHeader>

            <div>
              <Field label="Name" htmlFor="edit-cred-name">
                <Input
                  id="edit-cred-name"
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  maxLength={80}
                />
              </Field>
              <Field label="New GitHub token (optional)" htmlFor="edit-cred-token" className="mb-0">
                <Input
                  id="edit-cred-token"
                  type="password"
                  placeholder="Leave blank to keep the current token"
                  value={editToken}
                  onChange={(e) => setEditToken(e.target.value)}
                  autoComplete="new-password"
                />
              </Field>
            </div>

            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setEditing(null)} disabled={savingEdit}>
                Cancel
              </Button>
              <Button type="submit" disabled={savingEdit || !editName.trim()}>
                {savingEdit && <Spinner data-icon="inline-start" />}
                {savingEdit ? 'Saving…' : 'Save changes'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}
