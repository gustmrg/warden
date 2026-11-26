import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { CopyIcon, KeyRoundIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import {
  DetailItem,
  DetailList,
  Empty,
  Field,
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
import { GitCredentialsSection } from '@/components/git-credentials-section'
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
  const [name, setName] = useState('')
  const [scopePreset, setScopePreset] = useState<'read' | 'read_write'>('read')
  const [creating, setCreating] = useState(false)
  const [createdToken, setCreatedToken] = useState<string | null>(null)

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

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim()) return
    setCreating(true)
    try {
      const res = await createMyTokenApi({
        name: name.trim(),
        scopes: scopePreset === 'read_write' ? ['read', 'write'] : ['read'],
      })
      setCreatedToken(res.token)
      setName('')
      toast.success('API token created')
      await loadTokens()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create token')
    } finally {
      setCreating(false)
    }
  }

  const handleRevoke = async (id: string) => {
    try {
      await revokeMyTokenApi(id)
      toast.success('Token revoked')
      await loadTokens()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to revoke token')
    }
  }

  const copyToken = async () => {
    if (!createdToken) return
    await navigator.clipboard.writeText(createdToken)
    toast.success('Token copied to clipboard')
  }

  return (
    <>
      <PageHeader title="Settings" sub="Your account, personal API tokens, and preferences." />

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
        </DetailList>
      </PaddedCard>

      <SectionTitle>Personal API tokens</SectionTitle>
      <PaddedCard>
        <p className="mb-3 text-[13px] text-muted-foreground">
          Use personal tokens with <Mono>Authorization: Bearer &lt;token&gt;</Mono> for CLI tools or MCP integrations. Tokens
          inherit your role permissions.
        </p>

        <form onSubmit={handleCreate} className="flex flex-wrap items-end gap-2.5">
          <Field label="Token name" className="mb-0 min-w-52 flex-1">
            <Input
              placeholder="e.g. Cursor MCP"
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={80}
            />
          </Field>
          <Field label="Permissions" className="mb-0 w-44">
            <Select value={scopePreset} onValueChange={(v) => setScopePreset(v as 'read' | 'read_write')}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="read">Read only</SelectItem>
                <SelectItem value="read_write">Read &amp; write</SelectItem>
              </SelectContent>
            </Select>
          </Field>
          <Button type="submit" disabled={creating || !name.trim()}>
            <PlusIcon className="size-4" />
            {creating ? 'Creating…' : 'Create token'}
          </Button>
        </form>

        {createdToken && (
          <div className="mt-3 flex items-center gap-2 rounded-md border border-primary/30 bg-brand-soft px-3 py-2.5">
            <KeyRoundIcon className="size-4 shrink-0 text-primary" />
            <div className="min-w-0 flex-1">
              <div className="text-xs font-semibold">Copy your new token now — it won&apos;t be shown again</div>
              <Mono className="block truncate text-xs">{createdToken}</Mono>
            </div>
            <Button type="button" size="sm" variant="outline" onClick={copyToken}>
              <CopyIcon className="size-3.5" />
              Copy
            </Button>
          </div>
        )}
      </PaddedCard>

      <ListCard className="mt-3">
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
          <Empty>No personal API tokens yet.</Empty>
        )}
      </ListCard>

      <GitCredentialsSection />

      <SectionTitle>Appearance</SectionTitle>
      <PaddedCard>
        <Field label="Theme" className="mb-0">
          <Segmented
            value={theme}
            onChange={(v) => setTheme(v as Theme)}
            options={[
              ['light', 'Light'],
              ['dark', 'Dark'],
            ]}
          />
        </Field>
      </PaddedCard>
    </>
  )
}
