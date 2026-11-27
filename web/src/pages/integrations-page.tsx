import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Navigate } from 'react-router'
import { CheckIcon, CopyIcon, PencilIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Empty, Field, LinkButton, ListCard, Mono, Muted, Note, PaddedCard, PageHeader, Row, RowSide, RowTitle, SectionTitle } from '@/components/page'
import { Tag } from '@/components/tags'
import {
  createGitCredentialApi,
  deleteGitCredentialApi,
  fetchGitCredentialsApi,
  fetchSecretKeyApi,
  rotateSecretKeyApi,
  updateGitCredentialApi,
} from '@/lib/api'
import { formatDate } from '@/lib/dates'
import { copyToClipboard } from '@/lib/remediation'
import { isAdmin } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { GitCredential } from '@/types/domain'

export function IntegrationsPage() {
  const { me } = useSession()
  const admin = isAdmin(me)
  const [credentials, setCredentials] = useState<GitCredential[]>([])
  const [encryptionConfigured, setEncryptionConfigured] = useState(true)
  const [globalTokenConfigured, setGlobalTokenConfigured] = useState(false)
  const [loading, setLoading] = useState(true)
  const [addOpen, setAddOpen] = useState(false)
  const [editing, setEditing] = useState<GitCredential | null>(null)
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

  if (!admin) return <Navigate to="/vulnerabilities" replace />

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
      <PageHeader
        title="Integrations"
        sub="Organization-wide credentials Warden and your CI use to reach external systems."
        actions={
          <Button size="lg" onClick={() => setAddOpen(true)} disabled={!encryptionConfigured}>
            <PlusIcon className="size-4" />
            Add credential
          </Button>
        }
      />

      {!encryptionConfigured && (
        <Note tone="warn">
          <Mono>ENCRYPTION_KEY</Mono> is not configured on the server. Set it before storing Git credentials.
        </Note>
      )}

      <SectionTitle className="mt-0">Git credentials</SectionTitle>
      <p className="mb-3 text-[13px] text-muted-foreground">
        Reusable read-only GitHub tokens for pull-mode projects. Store one credential per organization and assign it under{' '}
        <b>Project → Settings</b>; rotating a token here updates every linked project. Tokens are encrypted at rest and only
        sent to <Mono>github.com</Mono>.
        {globalTokenConfigured && (
          <>
            {' '}
            Projects without a credential fall back to the server&apos;s global <Mono>GITHUB_TOKEN</Mono>.
          </>
        )}
      </p>

      <ListCard>
        {loading ? (
          <Empty>Loading credentials…</Empty>
        ) : credentials.length ? (
          credentials.map((c) => (
            <Row key={c.id}>
              <div className="min-w-0 flex-1">
                <RowTitle>
                  {c.name} <Mono className="ml-1.5 text-xs text-muted-foreground">{c.tokenHint}</Mono>
                </RowTitle>
                <Muted>GitHub · Updated {formatDate(c.updatedAt)}</Muted>
              </div>
              <RowSide className="flex-row items-center max-md:items-center">
                <Tag>
                  {c.projectCount === 0
                    ? 'Unused'
                    : `${c.projectCount} ${c.projectCount === 1 ? 'project' : 'projects'}`}
                </Tag>
                <Button variant="ghost" size="sm" onClick={() => setEditing(c)}>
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
          <Empty>
            No Git credentials saved yet.
            {encryptionConfigured && (
              <>
                {' '}
                <LinkButton className="font-medium" onClick={() => setAddOpen(true)}>
                  Add the first one
                </LinkButton>
              </>
            )}
          </Empty>
        )}
      </ListCard>

      <AddCredentialDialog open={addOpen} onOpenChange={setAddOpen} onSaved={load} />
      <EditCredentialDialog credential={editing} onClose={() => setEditing(null)} onSaved={load} />

      <SecretKeySection />
    </>
  )
}

function SecretKeySection() {
  const [info, setInfo] = useState<{ version: number; createdAt: string | null } | null>(null)
  const [newKey, setNewKey] = useState<string | null>(null)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [generating, setGenerating] = useState(false)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    fetchSecretKeyApi()
      .then(setInfo)
      .catch((err: unknown) => toast.error(err instanceof Error ? err.message : 'Failed to load the fingerprint key'))
  }, [])

  const generate = async () => {
    setGenerating(true)
    try {
      const res = await rotateSecretKeyApi()
      setNewKey(res.key)
      setInfo({ version: res.version, createdAt: res.createdAt })
      setConfirmOpen(false)
      toast.success(`Fingerprint key v${res.version} generated`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to generate the fingerprint key')
    } finally {
      setGenerating(false)
    }
  }

  const hasKey = !!info && info.version > 0

  return (
    <>
      <SectionTitle>Secret scanning key</SectionTitle>
      <p className="mb-3 text-[13px] text-muted-foreground">
        CI jobs running <Mono>warden-scan</Mono> use this key to fingerprint each leaked secret, so Warden can recognize the
        same credential across repositories without ever receiving it. Warden shows the key once and keeps only its version.
        Store it as the <Mono>WARDEN_FINGERPRINT_KEY</Mono> secret, ideally once as a GitHub organization secret.
      </p>
      <PaddedCard>
        {newKey && (
          <Note tone="ok">
            <b>New key (copy now, shown once):</b>
            <Mono className="mt-1 block font-bold break-all select-all">{newKey}</Mono>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="mt-2"
              onClick={async () => {
                await copyToClipboard(newKey)
                setCopied(true)
                window.setTimeout(() => setCopied(false), 2000)
              }}
            >
              {copied ? <CheckIcon data-icon="inline-start" /> : <CopyIcon data-icon="inline-start" />}
              {copied ? 'Copied' : 'Copy key'}
            </Button>
          </Note>
        )}
        <div className="flex flex-wrap items-center gap-3">
          <div className="min-w-0 flex-1 text-[13px]">
            {info === null ? (
              <span className="text-muted-foreground">Loading…</span>
            ) : hasKey ? (
              <>
                <b>Version {info.version}</b>
                <span className="text-muted-foreground"> · generated {formatDate(info.createdAt)}</span>
              </>
            ) : (
              <span className="text-muted-foreground">No key generated yet. Secret scanning reports are refused until one exists.</span>
            )}
          </div>
          <Button
            type="button"
            variant={hasKey ? 'outline' : 'default'}
            disabled={info === null || generating}
            onClick={() => (hasKey ? setConfirmOpen(true) : void generate())}
          >
            {generating && !confirmOpen && <Spinner data-icon="inline-start" />}
            {hasKey ? 'Rotate key' : 'Generate key'}
          </Button>
        </div>
      </PaddedCard>

      <Dialog open={confirmOpen} onOpenChange={(open) => !generating && setConfirmOpen(open)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Rotate the fingerprint key?</DialogTitle>
            <DialogDescription className="text-[12.5px]">
              CI jobs still using version {info?.version} are refused until <Mono>WARDEN_FINGERPRINT_KEY</Mono> is updated.
              Fingerprints change with the key, so secrets already reported show up again as new findings on their next
              scan.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setConfirmOpen(false)} disabled={generating}>
              Cancel
            </Button>
            <Button type="button" variant="destructive" onClick={() => void generate()} disabled={generating}>
              {generating && <Spinner data-icon="inline-start" />}
              Rotate key
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

function AddCredentialDialog({
  open,
  onOpenChange,
  onSaved,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSaved: () => Promise<void>
}) {
  const [name, setName] = useState('')
  const [token, setToken] = useState('')
  const [saving, setSaving] = useState(false)

  const close = () => {
    setName('')
    setToken('')
    onOpenChange(false)
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim() || !token.trim()) return
    setSaving(true)
    try {
      await createGitCredentialApi({ name: name.trim(), provider: 'github', token: token.trim() })
      toast.success('Git credential saved')
      close()
      await onSaved()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save Git credential')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close())}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={handleSubmit} className="grid gap-4">
          <DialogHeader>
            <DialogTitle>Add Git credential</DialogTitle>
            <DialogDescription className="text-[12.5px]">
              Use a fine-grained GitHub token with read-only access to repository contents.
            </DialogDescription>
          </DialogHeader>

          <div>
            <Field label="Name" htmlFor="new-cred-name">
              <Input
                id="new-cred-name"
                placeholder="e.g. Acme Corp GitHub"
                value={name}
                onChange={(e) => setName(e.target.value)}
                maxLength={80}
                autoFocus
              />
            </Field>
            <Field label="GitHub token" htmlFor="new-cred-token" className="mb-0">
              <Input
                id="new-cred-token"
                type="password"
                placeholder="github_pat_… or ghp_…"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                autoComplete="new-password"
              />
            </Field>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={close} disabled={saving}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving || !name.trim() || !token.trim()}>
              {saving && <Spinner data-icon="inline-start" />}
              {saving ? 'Saving…' : 'Add credential'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function EditCredentialDialog({
  credential,
  onClose,
  onSaved,
}: {
  credential: GitCredential | null
  onClose: () => void
  onSaved: () => Promise<void>
}) {
  return (
    <Dialog open={credential !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-md">
        {credential && <EditCredentialForm key={credential.id} credential={credential} onClose={onClose} onSaved={onSaved} />}
      </DialogContent>
    </Dialog>
  )
}

function EditCredentialForm({
  credential,
  onClose,
  onSaved,
}: {
  credential: GitCredential
  onClose: () => void
  onSaved: () => Promise<void>
}) {
  const [name, setName] = useState(credential.name)
  const [token, setToken] = useState('')
  const [saving, setSaving] = useState(false)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim()) return
    setSaving(true)
    try {
      await updateGitCredentialApi(credential.id, {
        name: name.trim(),
        ...(token.trim() ? { token: token.trim() } : {}),
      })
      toast.success(token.trim() ? 'Credential updated and token rotated' : 'Credential renamed')
      onClose()
      await onSaved()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update credential')
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-4">
      <DialogHeader>
        <DialogTitle>Edit Git credential</DialogTitle>
        <DialogDescription className="text-[12.5px]">
          Rename the credential or paste a new token to rotate it across all linked projects.
        </DialogDescription>
      </DialogHeader>

      <div>
        <Field label="Name" htmlFor="edit-cred-name">
          <Input id="edit-cred-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} />
        </Field>
        <Field label="New GitHub token (optional)" htmlFor="edit-cred-token" className="mb-0">
          <Input
            id="edit-cred-token"
            type="password"
            placeholder="Leave blank to keep the current token"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            autoComplete="new-password"
          />
        </Field>
      </div>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={saving}>
          Cancel
        </Button>
        <Button type="submit" disabled={saving || !name.trim()}>
          {saving && <Spinner data-icon="inline-start" />}
          {saving ? 'Saving…' : 'Save changes'}
        </Button>
      </DialogFooter>
    </form>
  )
}
