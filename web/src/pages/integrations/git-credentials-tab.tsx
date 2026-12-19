import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { MoreHorizontalIcon, PencilIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { FilterSelect } from '@/components/filter-select'
import { Empty, Field, LinkButton, ListCard, Mono, Muted, Note, Row, RowSide, RowTitle, SkeletonRows, TabToolbar } from '@/components/page'
import { Tag } from '@/components/tags'
import { createGitCredentialApi, deleteGitCredentialApi, fetchGitCredentialsApi, updateGitCredentialApi } from '@/lib/api'
import { formatDate } from '@/lib/dates'
import { GIT_CREDENTIALS_DOCS_URL } from '@/lib/domain'
import type { GitAccessScope, GitCredential, GitCredentialKind } from '@/types/domain'

const ACCESS_SCOPE_OPTIONS: [GitAccessScope, string][] = [
  ['read', 'Read only (pull mode)'],
  ['read_write', 'Read & write (pull mode and agent PRs)'],
]

const CREDENTIAL_KIND_OPTIONS: [GitCredentialKind, string][] = [
  ['token', 'Personal access token'],
  ['github_app', 'GitHub App'],
]

function parseGitHubID(raw: string): number | null {
  const value = Number(raw.trim())
  return Number.isSafeInteger(value) && value > 0 ? value : null
}

function PrivateKeyInput({
  id,
  fileName,
  onLoad,
}: {
  id: string
  fileName: string
  onLoad: (fileName: string, pem: string) => void
}) {
  return (
    <>
      <Input
        id={id}
        type="file"
        accept=".pem"
        onChange={(e) => {
          const file = e.target.files?.[0]
          if (!file) return
          void file.text().then((pem) => onLoad(file.name, pem))
        }}
      />
      {fileName && <Muted className="mt-1">Loaded {fileName}. Warden encrypts it and never shows it again.</Muted>}
    </>
  )
}

export function GitCredentialsTab() {
  const [credentials, setCredentials] = useState<GitCredential[]>([])
  const [encryptionConfigured, setEncryptionConfigured] = useState(true)
  const [globalTokenConfigured, setGlobalTokenConfigured] = useState(false)
  const [loading, setLoading] = useState(true)
  const [addOpen, setAddOpen] = useState(false)
  const [editing, setEditing] = useState<GitCredential | null>(null)
  const [toRemove, setToRemove] = useState<GitCredential | null>(null)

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
    void load()
  }, [load])

  const remove = async (c: GitCredential) => {
    try {
      await deleteGitCredentialApi(c.id)
      toast.success(`Credential "${c.name}" removed`)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove credential')
    }
  }

  return (
    <>
      <TabToolbar
        action={
          <Button size="lg" onClick={() => setAddOpen(true)} disabled={!encryptionConfigured}>
            <PlusIcon data-icon="inline-start" />
            Add credential
          </Button>
        }
      >
        GitHub tokens or Apps for pull-mode collection and agent pull requests, assigned under{' '}
        <b className="font-medium text-foreground">Project → Settings</b>.{' '}
        <a href={GIT_CREDENTIALS_DOCS_URL} target="_blank" rel="noreferrer" className="text-primary hover:underline">
          Learn more
        </a>
      </TabToolbar>

      {!encryptionConfigured && (
        <Note tone="warn">
          Set <Mono>ENCRYPTION_KEY</Mono> on the server before storing Git credentials.
        </Note>
      )}

      {loading ? (
        <SkeletonRows />
      ) : (
        <ListCard>
          {credentials.length ? (
            credentials.map((c) => (
              <Row key={c.id}>
                <div className="min-w-0 flex-1">
                  <RowTitle className="flex flex-wrap items-center gap-1.5">
                    <span>{c.name}</span>
                    <Mono className="text-xs font-normal text-muted-foreground">{c.tokenHint}</Mono>
                    <Tag tone={c.accessScope === 'read_write' ? 'info' : 'muted'}>
                      {c.accessScope === 'read_write' ? 'Read & write' : 'Read only'}
                    </Tag>
                  </RowTitle>
                  <Muted>
                    {c.kind === 'github_app' ? 'GitHub App' : 'GitHub token'} · Updated {formatDate(c.updatedAt)}
                  </Muted>
                </div>
                <RowSide className="flex-row flex-wrap items-center max-md:items-center">
                  <Tag>
                    {c.projectCount === 0
                      ? 'Unused'
                      : `${c.projectCount} ${c.projectCount === 1 ? 'project' : 'projects'}`}
                  </Tag>
                  <Button variant="ghost" size="sm" onClick={() => setEditing(c)}>
                    <PencilIcon className="size-3.5" />
                    Edit
                  </Button>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button variant="ghost" size="icon-sm" aria-label={`More actions for ${c.name}`}>
                        <MoreHorizontalIcon />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem variant="destructive" disabled={c.projectCount > 0} onSelect={() => setToRemove(c)}>
                        <Trash2Icon />
                        {c.projectCount > 0 ? 'Remove (unlink it from all projects first)' : 'Remove credential'}
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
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
      )}

      {globalTokenConfigured && (
        <p className="mt-2.5 text-xs text-muted-foreground">
          Pull-mode projects without a credential use the server&apos;s <Mono className="text-[11.5px]">GITHUB_TOKEN</Mono>.
        </p>
      )}

      <AddCredentialDialog open={addOpen} onOpenChange={setAddOpen} onSaved={load} />
      <EditCredentialDialog credential={editing} onClose={() => setEditing(null)} onSaved={load} />
      {toRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setToRemove(null)}
          title={`Remove "${toRemove.name}"?`}
          description="Warden deletes the encrypted secret. This can't be undone."
          confirmLabel="Remove credential"
          onConfirm={() => remove(toRemove)}
        />
      )}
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
  const [kind, setKind] = useState<GitCredentialKind>('token')
  const [name, setName] = useState('')
  const [accessScope, setAccessScope] = useState<GitAccessScope>('read')
  const [token, setToken] = useState('')
  const [appId, setAppId] = useState('')
  const [installationId, setInstallationId] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [keyFileName, setKeyFileName] = useState('')
  const [saving, setSaving] = useState(false)

  const close = () => {
    setKind('token')
    setName('')
    setAccessScope('read')
    setToken('')
    setAppId('')
    setInstallationId('')
    setPrivateKey('')
    setKeyFileName('')
    onOpenChange(false)
  }

  const parsedAppId = parseGitHubID(appId)
  const parsedInstallationId = parseGitHubID(installationId)
  const ready =
    name.trim() !== '' &&
    (kind === 'token' ? token.trim() !== '' : parsedAppId !== null && parsedInstallationId !== null && privateKey !== '')

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!ready) return
    setSaving(true)
    try {
      await createGitCredentialApi(
        kind === 'github_app'
          ? {
              kind,
              name: name.trim(),
              githubAppId: parsedAppId ?? 0,
              githubInstallationId: parsedInstallationId ?? 0,
              privateKey,
            }
          : { kind, name: name.trim(), accessScope, token: token.trim() },
      )
      toast.success('Git credential saved')
      close()
      await onSaved()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save Git credential')
    } finally {
      setSaving(false)
    }
  }

  let description = 'Use a fine-grained GitHub token with read-only access to repository contents.'
  if (kind === 'github_app') {
    description =
      'Warden checks the App with GitHub before saving. Its installation permissions set the access: Contents and Pull requests (Read and write) allow agent PRs.'
  } else if (accessScope === 'read_write') {
    description =
      'Use a fine-grained GitHub token with Contents (Read and write) and Pull requests (Read and write) permissions.'
  }

  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close())}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={handleSubmit} className="grid gap-4">
          <DialogHeader>
            <DialogTitle>Add Git credential</DialogTitle>
            <DialogDescription className="text-[12.5px]">{description}</DialogDescription>
          </DialogHeader>

          <div>
            <Field label="Type" htmlFor="new-cred-kind">
              <FilterSelect
                id="new-cred-kind"
                label="Type"
                value={kind}
                onChange={(v) => setKind(v as GitCredentialKind)}
                options={CREDENTIAL_KIND_OPTIONS}
              />
            </Field>
            <Field label="Name" htmlFor="new-cred-name">
              <Input
                id="new-cred-name"
                placeholder={kind === 'github_app' ? 'e.g. Warden GitHub App' : 'e.g. Acme Corp GitHub'}
                value={name}
                onChange={(e) => setName(e.target.value)}
                maxLength={80}
                autoFocus
              />
            </Field>
            {kind === 'github_app' ? (
              <>
                <div className="grid grid-cols-2 gap-3">
                  <Field label="App ID" htmlFor="new-cred-app-id">
                    <Input
                      id="new-cred-app-id"
                      inputMode="numeric"
                      placeholder="e.g. 1234567"
                      value={appId}
                      onChange={(e) => setAppId(e.target.value)}
                    />
                  </Field>
                  <Field label="Installation ID" htmlFor="new-cred-installation-id">
                    <Input
                      id="new-cred-installation-id"
                      inputMode="numeric"
                      placeholder="e.g. 89012345"
                      value={installationId}
                      onChange={(e) => setInstallationId(e.target.value)}
                    />
                  </Field>
                </div>
                <Field label="Private key (.pem)" htmlFor="new-cred-private-key" className="mb-0">
                  <PrivateKeyInput
                    id="new-cred-private-key"
                    fileName={keyFileName}
                    onLoad={(fileName, pem) => {
                      setKeyFileName(fileName)
                      setPrivateKey(pem)
                    }}
                  />
                </Field>
              </>
            ) : (
              <>
                <Field label="Permissions" htmlFor="new-cred-scope">
                  <FilterSelect
                    id="new-cred-scope"
                    label="Permissions"
                    value={accessScope}
                    onChange={(v) => setAccessScope(v as GitAccessScope)}
                    options={ACCESS_SCOPE_OPTIONS}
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
              </>
            )}
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={close} disabled={saving}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving || !ready}>
              {saving && <Spinner data-icon="inline-start" />}
              {saving ? (kind === 'github_app' ? 'Checking with GitHub…' : 'Saving…') : 'Add credential'}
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
  const isApp = credential.kind === 'github_app'
  const [name, setName] = useState(credential.name)
  const [accessScope, setAccessScope] = useState<GitAccessScope>(credential.accessScope)
  const [token, setToken] = useState('')
  const [installationId, setInstallationId] = useState(String(credential.githubInstallationId ?? ''))
  const [privateKey, setPrivateKey] = useState('')
  const [keyFileName, setKeyFileName] = useState('')
  const [saving, setSaving] = useState(false)

  const parsedInstallationId = parseGitHubID(installationId)
  const ready = name.trim() !== '' && (!isApp || parsedInstallationId !== null)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!ready) return
    setSaving(true)
    try {
      if (isApp) {
        // Sending the installation ID makes the API check the App with GitHub again, which also
        // picks up permission changes accepted on the installation since the last save.
        await updateGitCredentialApi(credential.id, {
          name: name.trim(),
          ...(parsedInstallationId !== null ? { githubInstallationId: parsedInstallationId } : {}),
          ...(privateKey ? { privateKey } : {}),
        })
        toast.success(privateKey ? 'Credential updated and private key rotated' : 'Credential updated')
      } else {
        await updateGitCredentialApi(credential.id, {
          name: name.trim(),
          accessScope,
          ...(token.trim() ? { token: token.trim() } : {}),
        })
        toast.success(token.trim() ? 'Credential updated and token rotated' : 'Credential updated')
      }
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
          {isApp
            ? `Rename the credential, change the installation, or upload a new private key. Saving checks the App with GitHub again. Commits come from ${credential.githubBotLogin ?? "the App's bot"}.`
            : 'Rename the credential, update its declared permissions, or paste a new token to rotate it across all linked projects.'}
        </DialogDescription>
      </DialogHeader>

      <div>
        <Field label="Name" htmlFor="edit-cred-name">
          <Input id="edit-cred-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} />
        </Field>
        {isApp ? (
          <>
            <div className="grid grid-cols-2 gap-3">
              <Field label="App ID" htmlFor="edit-cred-app-id">
                <Input id="edit-cred-app-id" value={String(credential.githubAppId ?? '')} disabled />
              </Field>
              <Field label="Installation ID" htmlFor="edit-cred-installation-id">
                <Input
                  id="edit-cred-installation-id"
                  inputMode="numeric"
                  value={installationId}
                  onChange={(e) => setInstallationId(e.target.value)}
                />
              </Field>
            </div>
            <Field label="New private key (optional)" htmlFor="edit-cred-private-key" className="mb-0">
              <PrivateKeyInput
                id="edit-cred-private-key"
                fileName={keyFileName}
                onLoad={(fileName, pem) => {
                  setKeyFileName(fileName)
                  setPrivateKey(pem)
                }}
              />
            </Field>
          </>
        ) : (
          <>
            <Field label="Permissions" htmlFor="edit-cred-scope">
              <FilterSelect
                id="edit-cred-scope"
                label="Permissions"
                value={accessScope}
                onChange={(v) => setAccessScope(v as GitAccessScope)}
                options={ACCESS_SCOPE_OPTIONS}
              />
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
          </>
        )}
      </div>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={saving}>
          Cancel
        </Button>
        <Button type="submit" disabled={saving || !ready}>
          {saving && <Spinner data-icon="inline-start" />}
          {saving ? (isApp ? 'Checking with GitHub…' : 'Saving…') : 'Save changes'}
        </Button>
      </DialogFooter>
    </form>
  )
}
