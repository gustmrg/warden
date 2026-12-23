import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  BanIcon,
  MoreHorizontalIcon,
  PencilIcon,
  PlugZapIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
} from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { FilterSelect } from '@/components/filter-select'
import { Empty, Field, ListCard, Mono, Muted, Note, Row, RowSide, RowTitle, SkeletonRows, TabToolbar } from '@/components/page'
import { Tag, type TagTone } from '@/components/tags'
import {
  createIntegrationApi,
  deleteIntegrationApi,
  fetchIntegrationContainersApi,
  fetchIntegrationsApi,
  revokeIntegrationApi,
  rotateIntegrationApi,
  testIntegrationApi,
  updateIntegrationApi,
} from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import type { IntegrationConnection, IntegrationProvider, IntegrationStatus, TrackerContainer } from '@/types/domain'

const PROVIDER_OPTIONS: [IntegrationProvider, string][] = [
  ['linear', 'Linear (API key)'],
  ['jira', 'Jira Cloud (email + API token)'],
  ['gitlab', 'GitLab (personal or project token)'],
]

const PROVIDER_LABEL: Record<IntegrationProvider, string> = {
  linear: 'Linear',
  jira: 'Jira Cloud',
  gitlab: 'GitLab',
}

const STATUS_LABEL: Record<IntegrationStatus, string> = {
  active: 'Active',
  error: 'Error',
  revoked: 'Revoked',
}

const STATUS_TONE: Record<IntegrationStatus, TagTone> = {
  active: 'ok',
  error: 'danger',
  revoked: 'muted',
}

function readAllowedContainers(config: Record<string, unknown> | undefined): string[] {
  const raw = config?.allowedContainers
  if (!Array.isArray(raw)) return []
  return raw.filter((v): v is string => typeof v === 'string' && v.trim() !== '')
}

function readExtraFilter(config: Record<string, unknown> | undefined): string {
  return typeof config?.extraFilter === 'string' ? config.extraFilter : ''
}

const LINEAR_BASE_URL = 'https://api.linear.app'

interface Credentials {
  apiKey: string
  email: string
  apiToken: string
}

const EMPTY_CREDENTIALS: Credentials = { apiKey: '', email: '', apiToken: '' }

function credentialPayload(provider: IntegrationProvider, { apiKey, email, apiToken }: Credentials) {
  return provider === 'jira' ? { email: email.trim(), apiToken: apiToken.trim() } : { apiKey: apiKey.trim() }
}

function parseOrigin(url: string): string | null {
  try {
    const { protocol, origin } = new URL(url)
    return protocol === 'https:' ? origin : null
  } catch {
    return null
  }
}

export function ConnectionsTab() {
  const [connections, setConnections] = useState<IntegrationConnection[]>([])
  const [encryptionConfigured, setEncryptionConfigured] = useState(true)
  const [allowedHosts, setAllowedHosts] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [testingId, setTestingId] = useState<string | null>(null)
  const [addOpen, setAddOpen] = useState(false)
  const [editing, setEditing] = useState<IntegrationConnection | null>(null)
  const [rotating, setRotating] = useState<IntegrationConnection | null>(null)
  const [toRevoke, setToRevoke] = useState<IntegrationConnection | null>(null)
  const [toRemove, setToRemove] = useState<IntegrationConnection | null>(null)

  const load = useCallback(async () => {
    try {
      const res = await fetchIntegrationsApi()
      setConnections(res.connections)
      setEncryptionConfigured(res.encryptionConfigured)
      setAllowedHosts(res.allowedHosts)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load integration connections')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const handleTest = async (c: IntegrationConnection) => {
    setTestingId(c.id)
    try {
      const res = await testIntegrationApi(c.id)
      if (res.ok) {
        toast.success(
          res.identity
            ? `Connected to ${PROVIDER_LABEL[c.provider]} as ${res.identity}`
            : `Connection "${c.name}" verified`,
        )
      } else {
        toast.error(res.error ?? `Connection test failed for "${c.name}"`)
      }
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to test connection')
    } finally {
      setTestingId(null)
    }
  }

  const handleRevoke = async (c: IntegrationConnection) => {
    try {
      await revokeIntegrationApi(c.id)
      toast.success(`Credentials revoked for "${c.name}"`)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to revoke credentials')
    }
  }

  const handleRemove = async (c: IntegrationConnection) => {
    try {
      await deleteIntegrationApi(c.id)
      toast.success(`Connection "${c.name}" removed`)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to remove connection')
    }
  }

  return (
    <>
      <TabToolbar
        action={
          <Button size="lg" onClick={() => setAddOpen(true)} disabled={!encryptionConfigured}>
            <PlusIcon data-icon="inline-start" />
            Add connection
          </Button>
        }
      >
        Organization-isolated connections for Jira Cloud, Linear, and GitLab. External writes start disabled by default and
        credentials are encrypted with AES-256-GCM.
      </TabToolbar>

      {!encryptionConfigured && (
        <Note tone="warn">
          Set <Mono>ENCRYPTION_KEY</Mono> on the server before storing integration credentials.
        </Note>
      )}

      {allowedHosts.length > 0 && (
        <Note>
          Approved internal hosts (<Mono>INTEGRATION_ALLOWED_HOSTS</Mono>):{' '}
          <Mono>{allowedHosts.join(', ')}</Mono>
        </Note>
      )}

      {loading ? (
        <SkeletonRows />
      ) : (
        <ListCard>
          {connections.length ? (
            connections.map((c) => {
              const isTesting = testingId === c.id
              const isRevoked = c.status === 'revoked'
              return (
                <Row key={c.id} className="items-start">
                  <div className="min-w-0 flex-1">
                    <RowTitle className="flex flex-wrap items-center gap-1.5">
                      <span>{c.name}</span>
                      <Tag tone="neutral">{PROVIDER_LABEL[c.provider]}</Tag>
                      <Tag tone={STATUS_TONE[c.status]}>{STATUS_LABEL[c.status]}</Tag>
                      <Tag tone={c.writeEnabled ? 'info' : 'muted'}>
                        {c.writeEnabled ? 'Writes enabled' : 'Read only'}
                      </Tag>
                    </RowTitle>
                    <Muted className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <Mono className="text-[11.5px]">{c.baseUrl}</Mono>
                      <span>·</span>
                      <Mono className="text-[11.5px]">{c.tokenHint}</Mono>
                    </Muted>
                    <Muted className="mt-0.5 text-[11.5px]">
                      {c.lastTestedAt ? `Last tested ${formatDateTime(c.lastTestedAt)}` : 'Not tested yet'}
                      {c.lastSyncedAt ? ` · Last synced ${formatDateTime(c.lastSyncedAt)}` : ''}
                      {readAllowedContainers(c.config).length > 0
                        ? ` · Allowed: ${readAllowedContainers(c.config).join(', ')}`
                        : ''}
                    </Muted>
                    {c.lastError && (
                      <div className="mt-1.5 rounded-md border border-danger-border bg-danger-soft px-2.5 py-1.5 text-[12px] text-danger-text">
                        {c.lastError}
                      </div>
                    )}
                  </div>
                  <RowSide className="flex-row flex-wrap items-center max-md:items-center">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={isTesting || isRevoked}
                      onClick={() => void handleTest(c)}
                    >
                      {isTesting ? <Spinner data-icon="inline-start" /> : <PlugZapIcon className="size-3.5" />}
                      {isTesting ? 'Testing…' : 'Test'}
                    </Button>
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
                      <DropdownMenuContent align="end" className="w-48">
                        <DropdownMenuItem onSelect={() => setRotating(c)}>
                          <RefreshCwIcon />
                          Rotate credential
                        </DropdownMenuItem>
                        <DropdownMenuItem disabled={isRevoked} onSelect={() => setToRevoke(c)}>
                          <BanIcon />
                          Revoke credential
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem variant="destructive" onSelect={() => setToRemove(c)}>
                          <Trash2Icon />
                          Remove connection
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </RowSide>
                </Row>
              )
            })
          ) : (
            <Empty>No external connections configured yet. Add Jira Cloud, Linear, or GitLab to get started.</Empty>
          )}
        </ListCard>
      )}

      <AddConnectionDialog open={addOpen} onClose={() => setAddOpen(false)} onCreated={load} />
      {editing && (
        <EditConnectionDialog connection={editing} onClose={() => setEditing(null)} onUpdated={load} />
      )}
      {rotating && (
        <RotateCredentialDialog connection={rotating} onClose={() => setRotating(null)} onRotated={load} />
      )}
      <ConfirmDialog
        open={toRevoke !== null}
        onOpenChange={(open) => !open && setToRevoke(null)}
        title={toRevoke ? `Revoke "${toRevoke.name}" credentials?` : ''}
        description="Warden will erase the encrypted credential and disable external writes immediately. You can rotate in a new credential later."
        confirmLabel="Revoke credential"
        onConfirm={() => (toRevoke ? handleRevoke(toRevoke) : undefined)}
      />
      <ConfirmDialog
        open={toRemove !== null}
        onOpenChange={(open) => !open && setToRemove(null)}
        title={toRemove ? `Remove "${toRemove.name}"?` : ''}
        description="This permanently deletes the connection and its encrypted credentials from Warden."
        confirmLabel="Remove connection"
        onConfirm={() => (toRemove ? handleRemove(toRemove) : undefined)}
      />
    </>
  )
}

function CredentialFields({
  provider,
  idPrefix,
  value,
  onChange,
  replacing = false,
}: {
  provider: IntegrationProvider
  idPrefix: string
  value: Credentials
  onChange: (next: Credentials) => void
  replacing?: boolean
}) {
  const prefix = replacing ? 'New ' : ''
  if (provider === 'jira') {
    return (
      <>
        <Field label="Integration account email" htmlFor={`${idPrefix}-email`}>
          <Input
            id={`${idPrefix}-email`}
            type="email"
            placeholder="warden-bot@acme.com"
            value={value.email}
            onChange={(e) => onChange({ ...value, email: e.target.value })}
            required
          />
        </Field>
        <Field label={`${prefix}Jira API token`} htmlFor={`${idPrefix}-jira-token`}>
          <Input
            id={`${idPrefix}-jira-token`}
            type="password"
            autoComplete="new-password"
            placeholder="ATATT..."
            value={value.apiToken}
            onChange={(e) => onChange({ ...value, apiToken: e.target.value })}
            required
          />
        </Field>
      </>
    )
  }
  return (
    <Field
      label={`${prefix}${provider === 'linear' ? 'Linear API key' : 'GitLab access token'}`}
      htmlFor={`${idPrefix}-api-key`}
    >
      <Input
        id={`${idPrefix}-api-key`}
        type="password"
        autoComplete="new-password"
        placeholder={provider === 'linear' ? 'lin_api_...' : 'glpat-...'}
        value={value.apiKey}
        onChange={(e) => onChange({ ...value, apiKey: e.target.value })}
        required
      />
    </Field>
  )
}

function AddConnectionDialog({
  open,
  onClose,
  onCreated,
}: {
  open: boolean
  onClose: () => void
  onCreated: () => Promise<void>
}) {
  const [provider, setProvider] = useState<IntegrationProvider>('linear')
  const [name, setName] = useState('')
  const [baseUrl, setBaseUrl] = useState(LINEAR_BASE_URL)
  const [credentials, setCredentials] = useState(EMPTY_CREDENTIALS)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleProviderChange = (next: IntegrationProvider) => {
    setProvider(next)
    setError(null)
    setCredentials(EMPTY_CREDENTIALS)
    setBaseUrl(next === 'linear' ? LINEAR_BASE_URL : '')
  }

  const reset = () => {
    setProvider('linear')
    setName('')
    setBaseUrl(LINEAR_BASE_URL)
    setCredentials(EMPTY_CREDENTIALS)
    setError(null)
  }

  const handleClose = () => {
    if (saving) return
    reset()
    onClose()
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    if (!name.trim()) {
      setError('Connection name is required.')
      return
    }
    if (provider === 'jira') {
      if (!baseUrl.trim() || !credentials.email.trim() || !credentials.apiToken.trim()) {
        setError('Site URL, account email, and API token are required for Jira Cloud.')
        return
      }
    } else {
      if (!baseUrl.trim() && provider !== 'linear') {
        setError('Instance HTTPS URL is required.')
        return
      }
      if (!credentials.apiKey.trim()) {
        setError('API key is required.')
        return
      }
    }

    setSaving(true)
    try {
      await createIntegrationApi({
        provider,
        name: name.trim(),
        baseUrl: baseUrl.trim() || undefined,
        ...credentialPayload(provider, credentials),
      })
      toast.success(`Connection "${name.trim()}" added (read-only)`)
      reset()
      onClose()
      await onCreated()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add connection')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && handleClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Add integration connection</DialogTitle>
          <DialogDescription>
            Credentials are encrypted at rest and never displayed again. External writes start disabled until enabled
            after testing.
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="space-y-3.5">
          {error && (
            <div className="rounded-md border border-danger-border bg-danger-soft px-3 py-2 text-[12.5px] text-danger-text">
              {error}
            </div>
          )}
          <Field label="Provider" htmlFor="conn-provider">
            <FilterSelect
              id="conn-provider"
              label="Provider"
              value={provider}
              onChange={(v) => handleProviderChange(v as IntegrationProvider)}
              options={PROVIDER_OPTIONS}
              className="w-full"
            />
          </Field>
          <Field label="Connection name" htmlFor="conn-name">
            <Input
              id="conn-name"
              placeholder={provider === 'jira' ? 'Acme Jira Cloud' : provider === 'linear' ? 'Linear Workspace' : 'Internal GitLab'}
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={80}
              required
            />
          </Field>
          <Field label="Base HTTPS URL" htmlFor="conn-base-url">
            <Input
              id="conn-base-url"
              type="url"
              placeholder={provider === 'jira' ? 'https://acme.atlassian.net' : 'https://gitlab.internal.corp'}
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              required={provider !== 'linear'}
            />
            <Muted className="mt-1">
              {provider === 'jira'
                ? 'For example: https://your-company.atlassian.net'
                : provider === 'gitlab'
                  ? 'Internal hosts must be listed in INTEGRATION_ALLOWED_HOSTS.'
                  : 'Default Linear GraphQL host is https://api.linear.app'}
            </Muted>
          </Field>
          <CredentialFields provider={provider} idPrefix="conn" value={credentials} onChange={setCredentials} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={handleClose} disabled={saving}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              {saving && <Spinner data-icon="inline-start" />}
              {saving ? 'Saving…' : 'Add connection'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function EditConnectionDialog({
  connection,
  onClose,
  onUpdated,
}: {
  connection: IntegrationConnection
  onClose: () => void
  onUpdated: () => Promise<void>
}) {
  const [name, setName] = useState(connection.name)
  const [baseUrl, setBaseUrl] = useState(connection.baseUrl)
  const [credentials, setCredentials] = useState(EMPTY_CREDENTIALS)
  const [writeEnabled, setWriteEnabled] = useState(connection.writeEnabled)
  const [allowedInput, setAllowedInput] = useState(() => readAllowedContainers(connection.config).join(', '))
  const [extraFilter, setExtraFilter] = useState(() => readExtraFilter(connection.config))
  const [containers, setContainers] = useState<TrackerContainer[]>([])
  const [loadingContainers, setLoadingContainers] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const isRevoked = connection.status === 'revoked'
  const writesLocked = !connection.writeEnabled && (connection.status !== 'active' || !connection.lastTestedAt)
  const isJira = connection.provider === 'jira'
  const origin = parseOrigin(baseUrl)
  const originChanged = origin !== null && origin !== parseOrigin(connection.baseUrl)
  const isIssueTracker = isJira || connection.provider === 'linear'

  const parsedAllowed = allowedInput
    .split(',')
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean)

  const toggleContainerKey = (key: string) => {
    const upper = key.toUpperCase()
    const next = parsedAllowed.includes(upper)
      ? parsedAllowed.filter((k) => k !== upper)
      : [...parsedAllowed, upper]
    setAllowedInput(next.join(', '))
  }

  const loadContainers = async () => {
    setLoadingContainers(true)
    setError(null)
    try {
      const res = await fetchIntegrationContainersApi(connection.id)
      setContainers(res.containers)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load projects/teams')
    } finally {
      setLoadingContainers(false)
    }
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    if (!name.trim()) {
      setError('Connection name is required.')
      return
    }
    if (origin === null) {
      setError('Enter a valid HTTPS URL.')
      return
    }
    if (originChanged && isJira && (!credentials.email.trim() || !credentials.apiToken.trim())) {
      setError('Account email and API token are required for the new host.')
      return
    }
    if (originChanged && !isJira && !credentials.apiKey.trim()) {
      setError('An API key is required for the new host.')
      return
    }

    const nextConfig: Record<string, unknown> = { ...(connection.config ?? {}) }
    if (isIssueTracker) {
      if (parsedAllowed.length > 0) {
        nextConfig.allowedContainers = Array.from(new Set(parsedAllowed))
      } else {
        delete nextConfig.allowedContainers
      }
      if (connection.provider === 'jira' && extraFilter.trim()) {
        nextConfig.extraFilter = extraFilter.trim()
      } else {
        delete nextConfig.extraFilter
      }
    }
    setSaving(true)
    try {
      await updateIntegrationApi(connection.id, {
        name: name.trim(),
        baseUrl: baseUrl.trim(),
        config: isIssueTracker ? nextConfig : undefined,
        writeEnabled: writeEnabled && !originChanged,
        ...(originChanged ? credentialPayload(connection.provider, credentials) : {}),
      })
      toast.success(`Connection "${name.trim()}" updated`)
      onClose()
      await onUpdated()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update connection')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open onOpenChange={(next) => !next && !saving && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Edit connection</DialogTitle>
          <DialogDescription>
            Update metadata or write access for {PROVIDER_LABEL[connection.provider]}. Use Rotate credential to replace
            secrets on the same host.
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="space-y-3.5">
          {error && (
            <div className="rounded-md border border-danger-border bg-danger-soft px-3 py-2 text-[12.5px] text-danger-text">
              {error}
            </div>
          )}
          <Field label="Connection name" htmlFor="edit-conn-name">
            <Input
              id="edit-conn-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={80}
              required
            />
          </Field>
          <Field label="Base HTTPS URL" htmlFor="edit-conn-url">
            <Input
              id="edit-conn-url"
              type="url"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              required
            />
            {originChanged && (
              <Muted className="mt-1">
                The saved credential is never sent to a new host, so enter one for <Mono>{origin}</Mono>.
              </Muted>
            )}
          </Field>
          {isIssueTracker && (
            <>
              <Field
                label={connection.provider === 'jira' ? 'Allowed Jira projects' : 'Allowed Linear teams'}
                htmlFor="edit-conn-allowed"
              >
                <div className="flex items-center gap-2">
                  <Input
                    id="edit-conn-allowed"
                    placeholder={connection.provider === 'jira' ? 'ASZ, ASF (leave blank for all)' : 'SWE, SEC (leave blank for all)'}
                    value={allowedInput}
                    onChange={(e) => setAllowedInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={loadingContainers || isRevoked}
                    onClick={() => void loadContainers()}
                  >
                    {loadingContainers && <Spinner data-icon="inline-start" />}
                    {loadingContainers ? 'Loading…' : 'Browse'}
                  </Button>
                </div>
                {containers.length > 0 && (
                  <div className="mt-2 flex max-h-28 flex-wrap gap-1.5 overflow-y-auto rounded-md border bg-subtle p-2">
                    {containers.map((ct) => {
                      const active = parsedAllowed.includes(ct.key.toUpperCase())
                      return (
                        <button
                          key={ct.id}
                          type="button"
                          onClick={() => toggleContainerKey(ct.key)}
                          className={`rounded border px-2 py-0.5 text-[11.5px] transition-colors ${
                            active
                              ? 'border-primary bg-primary text-primary-foreground'
                              : 'border-border bg-card text-foreground hover:bg-hover'
                          }`}
                        >
                          <span className="font-mono font-semibold">{ct.key}</span> · {ct.name}
                        </button>
                      )
                    })}
                  </div>
                )}
              </Field>
              {connection.provider === 'jira' && (
                <Field label="Additional JQL filter (optional)" htmlFor="edit-conn-jql">
                  <Input
                    id="edit-conn-jql"
                    placeholder='e.g. statusCategory != Done'
                    value={extraFilter}
                    onChange={(e) => setExtraFilter(e.target.value)}
                  />
                </Field>
              )}
            </>
          )}
          {originChanged && (
            <CredentialFields
              provider={connection.provider}
              idPrefix="edit-conn"
              value={credentials}
              onChange={setCredentials}
              replacing
            />
          )}
          <label className="flex items-start gap-2.5 rounded-md border p-3 text-[12.5px]">
            <Checkbox
              checked={writeEnabled && !originChanged}
              disabled={writesLocked || originChanged}
              onCheckedChange={(checked) => setWriteEnabled(checked === true)}
              className="mt-0.5"
            />
            <span className="space-y-0.5">
              <span className="block font-medium text-foreground">Allow external writes</span>
              <span className="block text-muted-foreground">
                {originChanged
                  ? 'Changing the host turns writes off. Save, then run Test before enabling them.'
                  : isRevoked
                    ? 'Rotate the credential, then run Test before enabling external writes.'
                    : writesLocked
                      ? 'Run Test first. Writes can be enabled once the connection test passes.'
                      : 'Keep disabled for read-only operation. Unchecking acts as an immediate kill switch.'}
              </span>
            </span>
          </label>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={saving}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              {saving && <Spinner data-icon="inline-start" />}
              {saving ? 'Saving…' : 'Save changes'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function RotateCredentialDialog({
  connection,
  onClose,
  onRotated,
}: {
  connection: IntegrationConnection
  onClose: () => void
  onRotated: () => Promise<void>
}) {
  const [credentials, setCredentials] = useState(EMPTY_CREDENTIALS)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const isJira = connection.provider === 'jira'

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    if (isJira && (!credentials.email.trim() || !credentials.apiToken.trim())) {
      setError('Account email and new API token are required.')
      return
    }
    if (!isJira && !credentials.apiKey.trim()) {
      setError('A new API key is required.')
      return
    }
    setSaving(true)
    try {
      await rotateIntegrationApi(connection.id, credentialPayload(connection.provider, credentials))
      toast.success(`Credentials rotated for "${connection.name}"`)
      onClose()
      await onRotated()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to rotate credentials')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open onOpenChange={(next) => !next && !saving && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Rotate credentials · {connection.name}</DialogTitle>
          <DialogDescription>
            Replaces the encrypted credential and restores the connection status to active. Run Test afterwards to
            verify access.
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="space-y-3.5">
          {error && (
            <div className="rounded-md border border-danger-border bg-danger-soft px-3 py-2 text-[12.5px] text-danger-text">
              {error}
            </div>
          )}
          <CredentialFields
            provider={connection.provider}
            idPrefix="rot"
            value={credentials}
            onChange={setCredentials}
            replacing
          />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={saving}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              {saving && <Spinner data-icon="inline-start" />}
              {saving ? 'Rotating…' : 'Rotate credential'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
