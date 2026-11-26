import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { CopyIcon, KeyRoundIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import {
  DetailItem,
  DetailList,
  Empty,
  Field,
  LinkButton,
  ListCard,
  Mono,
  Muted,
  PaddedCard,
  PageHeader,
  Row,
  RowSide,
  RowTitle,
  SectionTitle,
} from '@/components/page'
import { Segmented } from '@/components/segmented'
import { Tag } from '@/components/tags'
import { createMyTokenApi, fetchMyTokensApi, revokeMyTokenApi } from '@/lib/api'
import { formatDate } from '@/lib/dates'
import { ROLE_LABEL, roleScopeLabel } from '@/lib/domain'
import { useSession } from '@/providers/session'
import { useTheme, type Theme } from '@/providers/theme'
import type { UserAPIToken } from '@/types/domain'

export function SettingsPage() {
  const { me, myProjects } = useSession()
  const { theme, setTheme } = useTheme()
  const [tokens, setTokens] = useState<UserAPIToken[]>([])
  const [loadingTokens, setLoadingTokens] = useState(true)
  const [createOpen, setCreateOpen] = useState(false)

  const loadTokens = useCallback(async () => {
    try {
      const list = await fetchMyTokensApi()
      setTokens(list)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load API tokens')
    } finally {
      setLoadingTokens(false)
    }
  }, [])

  useEffect(() => {
    void loadTokens()
  }, [loadTokens])

  const handleRevoke = async (id: string) => {
    try {
      await revokeMyTokenApi(id)
      toast.success('Token revoked')
      await loadTokens()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to revoke token')
    }
  }

  return (
    <>
      <PageHeader title="Settings" sub="Your account, preferences, and personal API tokens." />

      <SectionTitle className="mt-0">Account</SectionTitle>
      <PaddedCard>
        <DetailList>
          <DetailItem label="Name">{me.name}</DetailItem>
          <DetailItem label="Email">{me.email}</DetailItem>
          <DetailItem label="Access">
            <div className="flex flex-wrap gap-1.25">
              {me.roles.map((r, i) => (
                <Tag key={r.assignmentId ?? i}>
                  {ROLE_LABEL[r.role]} · {roleScopeLabel(r)}
                </Tag>
              ))}
            </div>
          </DetailItem>
          <DetailItem label="Visible projects">{myProjects.length}</DetailItem>
          <DetailItem label="Authentication">Google SSO (OIDC)</DetailItem>
          <DetailItem label="Theme">
            <Segmented
              value={theme}
              onChange={(v) => setTheme(v as Theme)}
              options={[
                ['light', 'Light'],
                ['dark', 'Dark'],
              ]}
            />
          </DetailItem>
        </DetailList>
      </PaddedCard>

      <div className="mt-5.5 mb-2 flex flex-wrap items-end gap-x-3 gap-y-2">
        <div className="min-w-0 flex-1">
          <SectionTitle className="my-0">Personal API tokens</SectionTitle>
          <p className="mt-0.5 text-[13px] text-muted-foreground">
            Use with <Mono>Authorization: Bearer &lt;token&gt;</Mono> for CLI tools or MCP integrations. Tokens inherit your
            role permissions.
          </p>
        </div>
        <Button variant="outline" onClick={() => setCreateOpen(true)}>
          <PlusIcon className="size-4" />
          Create token
        </Button>
      </div>

      <ListCard>
        {loadingTokens ? (
          <Empty>Loading tokens…</Empty>
        ) : tokens.length ? (
          tokens.map((t) => (
            <Row key={t.id}>
              <div className="min-w-0 flex-1">
                <RowTitle>
                  {t.name} <Mono className="ml-1.5 text-xs text-muted-foreground">{t.tokenPrefix}…</Mono>
                </RowTitle>
                <Muted>
                  Scopes: {t.scopes.join(', ')} · Created {formatDate(t.createdAt)}
                  {t.lastUsedAt ? ` · Last used ${formatDate(t.lastUsedAt)}` : ' · Never used'}
                </Muted>
              </div>
              <RowSide>
                {t.revokedAt ? (
                  <Tag>Revoked</Tag>
                ) : (
                  <Button variant="ghost" size="sm" onClick={() => handleRevoke(t.id)}>
                    <Trash2Icon className="size-3.5" />
                    Revoke
                  </Button>
                )}
              </RowSide>
            </Row>
          ))
        ) : (
          <Empty>
            No personal API tokens yet.{' '}
            <LinkButton className="font-medium" onClick={() => setCreateOpen(true)}>
              Create one
            </LinkButton>
          </Empty>
        )}
      </ListCard>

      <CreateTokenDialog open={createOpen} onOpenChange={setCreateOpen} onCreated={loadTokens} />
    </>
  )
}

function CreateTokenDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onCreated: () => Promise<void>
}) {
  const [name, setName] = useState('')
  const [scopePreset, setScopePreset] = useState<'read' | 'read_write'>('read')
  const [creating, setCreating] = useState(false)
  const [createdToken, setCreatedToken] = useState<string | null>(null)

  const close = () => {
    setName('')
    setScopePreset('read')
    setCreatedToken(null)
    onOpenChange(false)
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim()) return
    setCreating(true)
    try {
      const res = await createMyTokenApi({
        name: name.trim(),
        scopes: scopePreset === 'read_write' ? ['read', 'write'] : ['read'],
      })
      setCreatedToken(res.token)
      await onCreated()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create token')
    } finally {
      setCreating(false)
    }
  }

  const copyToken = async () => {
    if (!createdToken) return
    await navigator.clipboard.writeText(createdToken)
    toast.success('Token copied to clipboard')
  }

  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close())}>
      <DialogContent className="sm:max-w-md">
        {createdToken ? (
          <div className="grid gap-4">
            <DialogHeader>
              <DialogTitle>Token created</DialogTitle>
              <DialogDescription className="text-[12.5px]">
                Copy your new token now. It won&apos;t be shown again.
              </DialogDescription>
            </DialogHeader>
            <div className="flex items-center gap-2 rounded-md border border-primary/30 bg-brand-soft px-3 py-2.5">
              <KeyRoundIcon className="size-4 shrink-0 text-primary" />
              <Mono className="min-w-0 flex-1 truncate text-xs">{createdToken}</Mono>
              <Button type="button" size="sm" variant="outline" onClick={copyToken}>
                <CopyIcon className="size-3.5" />
                Copy
              </Button>
            </div>
            <DialogFooter>
              <Button type="button" onClick={close}>
                Done
              </Button>
            </DialogFooter>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="grid gap-4">
            <DialogHeader>
              <DialogTitle>Create personal API token</DialogTitle>
              <DialogDescription className="text-[12.5px]">
                The token acts on your behalf and inherits your role permissions.
              </DialogDescription>
            </DialogHeader>

            <div>
              <Field label="Token name" htmlFor="token-name">
                <Input
                  id="token-name"
                  placeholder="e.g. Cursor MCP"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  maxLength={80}
                  autoFocus
                />
              </Field>
              <Field label="Permissions" className="mb-0">
                <Select value={scopePreset} onValueChange={(v) => setScopePreset(v as 'read' | 'read_write')}>
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="read">Read only</SelectItem>
                    <SelectItem value="read_write">Read &amp; write</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            <DialogFooter>
              <Button type="button" variant="outline" onClick={close} disabled={creating}>
                Cancel
              </Button>
              <Button type="submit" disabled={creating || !name.trim()}>
                {creating && <Spinner data-icon="inline-start" />}
                {creating ? 'Creating…' : 'Create token'}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
