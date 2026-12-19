import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Navigate } from 'react-router'
import { BotIcon, PencilIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { FilterSelect } from '@/components/filter-select'
import { Empty, Field, LinkButton, ListCard, Mono, Muted, Note, PageHeader, Row, RowSide, RowTitle, SectionTitle } from '@/components/page'
import { Tag } from '@/components/tags'
import {
  createAgentProfileApi,
  createGitCredentialApi,
  deleteAgentProfileApi,
  deleteGitCredentialApi,
  fetchAgentProfilesApi,
  fetchGitCredentialsApi,
  updateAgentProfileApi,
  updateGitCredentialApi,
} from '@/lib/api'
import { formatDate } from '@/lib/dates'
import { MAX_AGENT_TIMEOUT_MINUTES, buildAgentCommand, formatArgs, parseArgs } from '@/lib/agent-command'
import { isAdmin } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { AgentPreset, AgentProfile, GitAccessScope, GitCredential, GitCredentialKind } from '@/types/domain'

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

const AGENT_PRESET_META: Record<AgentPreset, { label: string; defaultBinary: string; modelPlaceholder: string }> = {
  claude: { label: 'Claude Code', defaultBinary: 'claude', modelPlaceholder: 'e.g. claude-sonnet-4-6' },
  codex: { label: 'Codex CLI', defaultBinary: 'codex', modelPlaceholder: 'e.g. o3 or gpt-5-codex' },
  opencode: { label: 'OpenCode', defaultBinary: 'opencode', modelPlaceholder: 'e.g. anthropic/claude-sonnet-4-6' },
  gemini: { label: 'Gemini CLI', defaultBinary: 'gemini', modelPlaceholder: 'e.g. gemini-2.5-pro' },
  pi: { label: 'Pi Coding Agent', defaultBinary: 'pi', modelPlaceholder: 'e.g. anthropic/claude-sonnet-4-6' },
  custom: { label: 'Custom CLI', defaultBinary: '', modelPlaceholder: 'Optional model flag value' },
}

const AGENT_PRESET_OPTIONS: [AgentPreset, string][] = (
  Object.entries(AGENT_PRESET_META) as [AgentPreset, (typeof AGENT_PRESET_META)[AgentPreset]][]
).map(([key, meta]) => [key, meta.label])

function formatTimeoutMinutes(seconds: number): string {
  const mins = Math.round(seconds / 60)
  return `${mins} min`
}

export function IntegrationsPage() {
  const { me } = useSession()
  const admin = isAdmin(me)

  const [credentials, setCredentials] = useState<GitCredential[]>([])
  const [encryptionConfigured, setEncryptionConfigured] = useState(true)
  const [globalTokenConfigured, setGlobalTokenConfigured] = useState(false)
  const [loadingCreds, setLoadingCreds] = useState(true)
  const [addCredOpen, setAddCredOpen] = useState(false)
  const [editingCred, setEditingCred] = useState<GitCredential | null>(null)
  const [credToRemove, setCredToRemove] = useState<GitCredential | null>(null)

  const [profiles, setProfiles] = useState<AgentProfile[]>([])
  const [loadingAgents, setLoadingAgents] = useState(true)
  const [addAgentOpen, setAddAgentOpen] = useState(false)
  const [editingAgent, setEditingAgent] = useState<AgentProfile | null>(null)
  const [agentToRemove, setAgentToRemove] = useState<AgentProfile | null>(null)

  const loadCredentials = useCallback(async () => {
    try {
      const res = await fetchGitCredentialsApi()
      setCredentials(res.credentials)
      setEncryptionConfigured(res.encryptionConfigured)
      setGlobalTokenConfigured(res.globalTokenConfigured)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load Git credentials')
    } finally {
      setLoadingCreds(false)
    }
  }, [])

  const loadAgents = useCallback(async () => {
    try {
      const list = await fetchAgentProfilesApi()
      setProfiles(list)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load coding agent profiles')
    } finally {
      setLoadingAgents(false)
    }
  }, [])

  useEffect(() => {
    if (!admin) return
    void loadCredentials()
    void loadAgents()
  }, [admin, loadCredentials, loadAgents])

  if (!admin) return <Navigate to="/vulnerabilities" replace />

  const handleDeleteCred = async (c: GitCredential) => {
    try {
      await deleteGitCredentialApi(c.id)
      toast.success(`Credential "${c.name}" removed`)
      await loadCredentials()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove credential')
    }
  }

  const handleDeleteAgent = async (ap: AgentProfile) => {
    try {
      await deleteAgentProfileApi(ap.id)
      toast.success(`Agent profile "${ap.name}" removed`)
      await loadAgents()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove agent profile')
    }
  }

  return (
    <>
      <PageHeader
        title="Integrations"
        sub="Organization-wide credentials and coding agent CLIs used by Warden."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="lg" onClick={() => setAddAgentOpen(true)}>
              <BotIcon className="size-4" />
              Add coding agent
            </Button>
            <Button size="lg" onClick={() => setAddCredOpen(true)} disabled={!encryptionConfigured}>
              <PlusIcon className="size-4" />
              Add credential
            </Button>
          </div>
        }
      />

      {!encryptionConfigured && (
        <Note tone="warn">
          <Mono>ENCRYPTION_KEY</Mono> is not configured on the server. Set it before storing Git credentials.
        </Note>
      )}

      <div className="mt-1 mb-2 flex flex-wrap items-center justify-between gap-2">
        <SectionTitle className="m-0">Git credentials</SectionTitle>
      </div>
      <p className="mb-3 text-[13px] text-muted-foreground">
        Reusable GitHub tokens or GitHub Apps for pull-mode collection and automated remediation PRs. Store one
        credential per organization and assign it under <b>Project → Settings</b>; rotating a token here updates every
        linked project. With a GitHub App, remediation commits and PRs come from the App&apos;s bot instead of a
        person. Secrets are encrypted at rest and only sent to <Mono>github.com</Mono>.
        {globalTokenConfigured && (
          <>
            {' '}
            Pull-mode projects without a credential fall back to the server&apos;s global <Mono>GITHUB_TOKEN</Mono>.
          </>
        )}
      </p>

      <ListCard>
        {loadingCreds ? (
          <Empty>Loading credentials…</Empty>
        ) : credentials.length ? (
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
                <Button variant="ghost" size="sm" onClick={() => setEditingCred(c)}>
                  <PencilIcon className="size-3.5" />
                  Edit
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={c.projectCount > 0}
                  title={c.projectCount > 0 ? 'Unlink this credential from all projects before removing it' : undefined}
                  onClick={() => setCredToRemove(c)}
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
                <LinkButton className="font-medium" onClick={() => setAddCredOpen(true)}>
                  Add the first one
                </LinkButton>
              </>
            )}
          </Empty>
        )}
      </ListCard>

      <div className="mt-7 mb-2 flex flex-wrap items-center justify-between gap-2">
        <SectionTitle className="m-0">Coding agents</SectionTitle>
        <Button variant="outline" size="sm" onClick={() => setAddAgentOpen(true)}>
          <PlusIcon data-icon="inline-start" />
          Add agent profile
        </Button>
      </div>
      <p className="mb-3 text-[13px] text-muted-foreground">
        Configure which local coding agent CLIs the Warden worker can invoke inside isolated{' '}
        <Mono>~/.warden/</Mono> worktrees to fix vulnerabilities and open pull requests. Users choose a profile when
        triggering a fix.
      </p>

      <ListCard>
        {loadingAgents ? (
          <Empty>Loading coding agents…</Empty>
        ) : profiles.length ? (
          profiles.map((ap) => (
            <Row key={ap.id}>
              <div className="min-w-0 flex-1">
                <RowTitle className="flex flex-wrap items-center gap-1.5">
                  <span>{ap.name}</span>
                  <Tag tone="neutral">{AGENT_PRESET_META[ap.preset].label}</Tag>
                  {ap.isDefault && <Tag tone="ok">Default</Tag>}
                  {!ap.enabled && <Tag tone="muted">Disabled</Tag>}
                </RowTitle>
                <Muted className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span>
                    CLI: <Mono className="text-[11.5px]">{ap.binary}</Mono>
                  </span>
                  {ap.model && (
                    <span>
                      · Model: <Mono className="text-[11.5px]">{ap.model}</Mono>
                    </span>
                  )}
                  <span>· Timeout: {formatTimeoutMinutes(ap.timeoutSeconds)}</span>
                  {ap.extraArgs.length > 0 && <span>· {ap.extraArgs.length} extra args</span>}
                </Muted>
              </div>
              <RowSide className="flex-row flex-wrap items-center max-md:items-center">
                <Tag>
                  {ap.projectCount === 0
                    ? 'No overrides'
                    : `${ap.projectCount} ${ap.projectCount === 1 ? 'project' : 'projects'}`}
                </Tag>
                <Button variant="ghost" size="sm" onClick={() => setEditingAgent(ap)}>
                  <PencilIcon className="size-3.5" />
                  Edit
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setAgentToRemove(ap)}
                >
                  <Trash2Icon className="size-3.5" />
                  Remove
                </Button>
              </RowSide>
            </Row>
          ))
        ) : (
          <Empty>
            No coding agent profiles configured yet.{' '}
            <LinkButton className="font-medium" onClick={() => setAddAgentOpen(true)}>
              Add the first one
            </LinkButton>
          </Empty>
        )}
      </ListCard>

      <AddCredentialDialog open={addCredOpen} onOpenChange={setAddCredOpen} onSaved={loadCredentials} />
      <EditCredentialDialog credential={editingCred} onClose={() => setEditingCred(null)} onSaved={loadCredentials} />
      <AgentProfileDialog
        open={addAgentOpen}
        onOpenChange={setAddAgentOpen}
        onSaved={loadAgents}
        isFirst={profiles.length === 0}
      />
      <EditAgentProfileDialog profile={editingAgent} onClose={() => setEditingAgent(null)} onSaved={loadAgents} />
      {credToRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setCredToRemove(null)}
          title={`Remove "${credToRemove.name}"?`}
          description="Warden deletes the encrypted secret. This can't be undone."
          confirmLabel="Remove credential"
          onConfirm={() => handleDeleteCred(credToRemove)}
        />
      )}
      {agentToRemove && (
        <ConfirmDialog
          open
          onOpenChange={(open) => !open && setAgentToRemove(null)}
          title={`Remove "${agentToRemove.name}"?`}
          description={
            agentToRemove.projectCount > 0
              ? `${agentToRemove.projectCount} ${agentToRemove.projectCount === 1 ? 'project uses' : 'projects use'} this profile and will fall back to the organization default.`
              : 'Users can no longer pick this profile when they trigger a fix.'
          }
          confirmLabel="Remove profile"
          onConfirm={() => handleDeleteAgent(agentToRemove)}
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

function AgentProfileDialog({
  open,
  onOpenChange,
  onSaved,
  isFirst,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSaved: () => Promise<void>
  isFirst: boolean
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
        {open && (
          <AgentProfileForm
            mode="create"
            initial={{
              name: '',
              preset: 'claude',
              binary: 'claude',
              model: '',
              extraArgs: '',
              timeoutMinutes: '15',
              isDefault: isFirst,
              enabled: true,
            }}
            onClose={() => onOpenChange(false)}
            onSaved={onSaved}
          />
        )}
      </DialogContent>
    </Dialog>
  )
}

function EditAgentProfileDialog({
  profile,
  onClose,
  onSaved,
}: {
  profile: AgentProfile | null
  onClose: () => void
  onSaved: () => Promise<void>
}) {
  return (
    <Dialog open={profile !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
        {profile && (
          <AgentProfileForm
            key={profile.id}
            mode="edit"
            profileId={profile.id}
            initial={{
              name: profile.name,
              preset: profile.preset,
              binary: profile.binary,
              model: profile.model ?? '',
              extraArgs: formatArgs(profile.extraArgs),
              timeoutMinutes: String(Math.round(profile.timeoutSeconds / 60)),
              isDefault: profile.isDefault,
              enabled: profile.enabled,
            }}
            onClose={onClose}
            onSaved={onSaved}
          />
        )}
      </DialogContent>
    </Dialog>
  )
}

interface AgentFormState {
  name: string
  preset: AgentPreset
  binary: string
  model: string
  extraArgs: string
  timeoutMinutes: string
  isDefault: boolean
  enabled: boolean
}

function AgentProfileForm({
  mode,
  profileId,
  initial,
  onClose,
  onSaved,
}: {
  mode: 'create' | 'edit'
  profileId?: string
  initial: AgentFormState
  onClose: () => void
  onSaved: () => Promise<void>
}) {
  const [form, setForm] = useState<AgentFormState>(initial)
  const [saving, setSaving] = useState(false)

  const presetMeta = AGENT_PRESET_META[form.preset]
  const parsedArgs = parseArgs(form.extraArgs)
  const commandBinary = form.binary.trim() || presetMeta.defaultBinary || 'agent'
  const commandArgs = parsedArgs.ok ? buildAgentCommand(form.preset, form.model, parsedArgs.args) : null

  const handlePresetChange = (next: AgentPreset) => {
    setForm((prev) => {
      const prevDefault = AGENT_PRESET_META[prev.preset].defaultBinary
      const nextDefault = AGENT_PRESET_META[next].defaultBinary
      const shouldUpdateBinary = !prev.binary.trim() || prev.binary.trim() === prevDefault
      return {
        ...prev,
        preset: next,
        binary: shouldUpdateBinary ? nextDefault : prev.binary,
      }
    })
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!parsedArgs.ok) {
      toast.error(`Extra CLI arguments: ${parsedArgs.error}`)
      return
    }
    const mins = Number(form.timeoutMinutes)
    if (!Number.isInteger(mins) || mins < 1 || mins > MAX_AGENT_TIMEOUT_MINUTES) {
      toast.error(`Timeout must be a whole number of minutes between 1 and ${MAX_AGENT_TIMEOUT_MINUTES}`)
      return
    }
    const payload = {
      name: form.name.trim(),
      preset: form.preset,
      binary: form.binary.trim(),
      model: form.model.trim() || null,
      extraArgs: parsedArgs.args,
      timeoutSeconds: Math.round(mins * 60),
      isDefault: form.enabled ? form.isDefault : false,
      enabled: form.enabled,
    }
    if (!payload.name || !payload.binary) return

    setSaving(true)
    try {
      if (mode === 'create') {
        await createAgentProfileApi(payload)
        toast.success(`Agent profile "${payload.name}" added`)
      } else if (profileId) {
        await updateAgentProfileApi(profileId, payload)
        toast.success(`Agent profile "${payload.name}" updated`)
      }
      onClose()
      await onSaved()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save coding agent profile')
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={handleSubmit} className="grid gap-4">
      <DialogHeader>
        <DialogTitle>{mode === 'create' ? 'Add coding agent profile' : 'Edit coding agent profile'}</DialogTitle>
        <DialogDescription className="text-[12.5px]">
          Define the CLI executable and options the Warden worker invokes when remediating a vulnerability.
        </DialogDescription>
      </DialogHeader>

      <div>
        <Field label="Display name" htmlFor="agent-name">
          <Input
            id="agent-name"
            placeholder="e.g. Claude Code (Sonnet)"
            value={form.name}
            onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
            maxLength={80}
            autoFocus
          />
        </Field>

        <div className="grid grid-cols-2 gap-3 max-sm:grid-cols-1">
          <Field label="CLI preset" htmlFor="agent-preset">
            <FilterSelect
              id="agent-preset"
              label="CLI preset"
              value={form.preset}
              onChange={(v) => handlePresetChange(v as AgentPreset)}
              options={AGENT_PRESET_OPTIONS}
            />
          </Field>

          <Field label="Executable name or path" htmlFor="agent-binary">
            <Input
              id="agent-binary"
              placeholder={presetMeta.defaultBinary || 'e.g. /usr/local/bin/my-agent'}
              value={form.binary}
              onChange={(e) => setForm((f) => ({ ...f, binary: e.target.value }))}
              maxLength={120}
            />
          </Field>
        </div>

        <div className="grid grid-cols-2 gap-3 max-sm:grid-cols-1">
          <Field label="Model (optional)" htmlFor="agent-model">
            <Input
              id="agent-model"
              placeholder={presetMeta.modelPlaceholder}
              value={form.model}
              onChange={(e) => setForm((f) => ({ ...f, model: e.target.value }))}
              maxLength={120}
            />
          </Field>

          <Field label="Timeout (minutes)" htmlFor="agent-timeout">
            <Input
              id="agent-timeout"
              type="number"
              min={1}
              max={MAX_AGENT_TIMEOUT_MINUTES}
              value={form.timeoutMinutes}
              onChange={(e) => setForm((f) => ({ ...f, timeoutMinutes: e.target.value }))}
            />
          </Field>
        </div>

        <Field label="Extra CLI arguments (optional)" htmlFor="agent-extra-args">
          <Textarea
            id="agent-extra-args"
            rows={2}
            placeholder="--max-turns 15"
            value={form.extraArgs}
            onChange={(e) => setForm((f) => ({ ...f, extraArgs: e.target.value }))}
            aria-invalid={!parsedArgs.ok}
            className="font-mono text-xs"
          />
          {parsedArgs.ok ? (
            <p className="mt-1 text-[11.5px] text-muted-foreground">
              Write them as on a command line. Quote a value that has spaces, for example{' '}
              <Mono className="text-[11px]">-c &apos;model=&quot;a b&quot;&apos;</Mono>. Warden never runs them through a
              shell.
            </p>
          ) : (
            <p className="mt-1 text-[11.5px] text-danger-text">{parsedArgs.error}</p>
          )}
        </Field>

        {commandArgs && (
          <div className="mb-3 grid gap-1.5 rounded-md border bg-subtle/40 px-3 py-2.5">
            <div className="text-xs font-medium text-muted-foreground">Command the worker runs</div>
            <Mono className="block text-[11.5px] break-all text-foreground">{formatArgs([commandBinary, ...commandArgs])}</Mono>
            {parsedArgs.ok && parsedArgs.args.length > 0 && (
              <div className="flex flex-wrap items-center gap-1">
                <span className="text-[11px] text-muted-foreground">
                  {parsedArgs.args.length} extra {parsedArgs.args.length === 1 ? 'argument' : 'arguments'}:
                </span>
                {parsedArgs.args.map((arg, i) => (
                  <Mono key={i} className="rounded border bg-card px-1.5 py-px text-[11px]">
                    {arg === '' ? '""' : arg}
                  </Mono>
                ))}
              </div>
            )}
            <p className="text-[11px] text-muted-foreground">The remediation prompt is sent on stdin.</p>
          </div>
        )}

        <div className="flex flex-wrap gap-4 pt-1">
          <label className="inline-flex cursor-pointer items-center gap-2 text-[13px]">
            <Checkbox
              checked={form.enabled}
              onCheckedChange={(v) => {
                const nextEnabled = v === true
                setForm((f) => ({ ...f, enabled: nextEnabled, isDefault: nextEnabled ? f.isDefault : false }))
              }}
            />
            Enabled
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2 text-[13px]">
            <Checkbox
              checked={form.isDefault}
              disabled={!form.enabled}
              onCheckedChange={(v) => setForm((f) => ({ ...f, isDefault: v === true }))}
            />
            Organization default
          </label>
        </div>
      </div>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={saving}>
          Cancel
        </Button>
        <Button type="submit" disabled={saving || !form.name.trim() || !form.binary.trim()}>
          {saving && <Spinner data-icon="inline-start" />}
          {saving ? 'Saving…' : mode === 'create' ? 'Add agent profile' : 'Save changes'}
        </Button>
      </DialogFooter>
    </form>
  )
}
