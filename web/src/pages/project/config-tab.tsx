import { useEffect, useState, type FormEvent } from 'react'
import { z } from 'zod'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { DetailItem, DetailList, Field, LinkButton, Mono, Note, PaddedCard, SectionTitle } from '@/components/page'
import { FilterSelect } from '@/components/filter-select'
import { SoonTag } from '@/components/tags'
import {
  createProjectTokenApi,
  fetchProjectDetailApi,
  revokeProjectTokenApi,
  updateProjectApi,
} from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import { useSession } from '@/providers/session'
import type { CollectMode, Project, ProjectToken } from '@/types/domain'

interface ConfigForm {
  analyzeDependencies: boolean
  mode: CollectMode
  frequency: string
  privatePatterns: string
  staleDays: string
}

const configSchema = z.object({
  privatePatterns: z.string().trim(),
  staleDays: z.coerce
    .number('Informe um número de dias.')
    .int('Informe um número inteiro de dias.')
    .min(1, 'O mínimo é 1 dia.')
    .max(365, 'O máximo é 365 dias.'),
})

const fromProject = (p: Project): ConfigForm => ({
  analyzeDependencies: true,
  mode: p.mode,
  frequency: String(p.interval),
  privatePatterns: p.privatePatterns,
  staleDays: String(p.staleDays),
})

export function ConfigTab({ project: p }: { project: Project }) {
  const { refresh } = useSession()
  const [saved, setSaved] = useState<ConfigForm>(() => fromProject(p))
  const [form, setForm] = useState<ConfigForm>(saved)
  const [staleDaysError, setStaleDaysError] = useState<string>()
  const [saving, setSaving] = useState(false)
  const [tokens, setTokens] = useState<ProjectToken[]>([])
  const [newRawToken, setNewRawToken] = useState<string | null>(null)

  const loadTokens = async () => {
    try {
      const detail = await fetchProjectDetailApi(p.id)
      setTokens(detail.tokens)
    } catch {
      // ignora silenciosamente se offline
    }
  }

  useEffect(() => {
    void loadTokens()
  }, [p.id])

  const dirty = (Object.keys(form) as (keyof ConfigForm)[]).some((k) => form[k] !== saved[k])
  const set = <K extends keyof ConfigForm>(key: K, value: ConfigForm[K]) => setForm((f) => ({ ...f, [key]: value }))
  const mode = form.mode

  const save = async (e: FormEvent) => {
    e.preventDefault()
    const result = configSchema.safeParse(form)
    if (!result.success) {
      setStaleDaysError(result.error.issues.find((i) => i.path[0] === 'staleDays')?.message)
      return
    }

    const patterns = result.data.privatePatterns
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)

    setSaving(true)
    try {
      await updateProjectApi(p.id, {
        collectionMode: form.mode,
        scanIntervalHours: Number(form.frequency) as 6 | 12 | 24,
        staleAfterDays: result.data.staleDays,
        privatePackagePatterns: patterns,
      })
      const next = { ...form, privatePatterns: patterns.join(', '), staleDays: String(result.data.staleDays) }
      setSaved(next)
      setForm(next)
      setStaleDaysError(undefined)
      await refresh()
      toast.success('Configurações salvas no banco')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Erro ao salvar configurações')
    } finally {
      setSaving(false)
    }
  }

  const discard = () => {
    setForm(saved)
    setStaleDaysError(undefined)
  }

  const handleGenerateToken = async () => {
    try {
      const res = await createProjectTokenApi(p.id, 'ci')
      setNewRawToken(res.token)
      await loadTokens()
      toast.success('Novo token gerado')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Erro ao gerar token')
    }
  }

  const handleRevokeToken = async (tokenId: string) => {
    try {
      await revokeProjectTokenApi(p.id, tokenId)
      await loadTokens()
      toast.success('Token revogado')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Erro ao revogar token')
    }
  }

  const activeTokens = tokens.filter((t) => !t.revokedAt)

  return (
    <>
      <PaddedCard>
        <form onSubmit={save} noValidate>
          <Field label="O que analisar">
            <div className="flex flex-wrap gap-4">
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-[13.5px]">
                <Checkbox checked={form.analyzeDependencies} onCheckedChange={(v) => set('analyzeDependencies', v === true)} />{' '}
                Vulnerabilidades em dependências
              </label>
              <label className="inline-flex items-center gap-1.5 text-[13.5px] text-muted-foreground">
                <Checkbox disabled /> Segredos vazados <SoonTag />
              </label>
            </div>
          </Field>
          <Field label="Como coletar" htmlFor="collect-mode">
            <FilterSelect
              id="collect-mode"
              label="Como coletar"
              value={form.mode}
              onChange={(v) => set('mode', v as CollectMode)}
              options={[
                ['push', 'Via CI — sem acesso ao código'],
                ['pull', 'Acesso direto ao repositório (Fase 4)'],
              ]}
            />
          </Field>
          <Field label="Frequência da reavaliação" htmlFor="frequency">
            <FilterSelect
              id="frequency"
              label="Frequência da reavaliação"
              value={form.frequency}
              onChange={(v) => set('frequency', v)}
              options={[
                ['6', '6 horas'],
                ['12', '12 horas'],
                ['24', '24 horas'],
              ]}
            />
          </Field>
          <Field label="Prefixos de pacotes privados ignorados na API do OSV (separados por vírgula)" htmlFor="private-patterns">
            <Input
              id="private-patterns"
              placeholder="ex.: @minha-empresa/*, Empresa.*"
              value={form.privatePatterns}
              onChange={(e) => set('privatePatterns', e.target.value)}
            />
          </Field>
          <Field label="Alertar inventário obsoleto após (dias)" htmlFor="stale-days">
            <Input
              id="stale-days"
              type="number"
              min={1}
              max={365}
              value={form.staleDays}
              onChange={(e) => set('staleDays', e.target.value)}
              aria-invalid={!!staleDaysError}
              className="w-32"
            />
            {staleDaysError && <p className="mt-1.25 text-[11.5px] text-danger-text">{staleDaysError}</p>}
          </Field>

          <div className="flex flex-wrap items-center gap-2 border-t pt-4">
            <Button type="submit" size="lg" disabled={!dirty || saving}>
              {saving ? 'Salvando...' : 'Salvar alterações'}
            </Button>
            <Button type="button" variant="outline" size="lg" disabled={!dirty || saving} onClick={discard}>
              Descartar
            </Button>
            {dirty && <span className="text-xs text-muted-foreground">Há alterações não salvas.</span>}
          </div>
        </form>
      </PaddedCard>

      {mode === 'push' && (
        <>
          <SectionTitle>Envio de SBOM (Push)</SectionTitle>
          <PaddedCard>
            <Note>Neste modo o Warden não acessa seu repositório. O CI (ou um comando local) gera o SBOM CycloneDX e envia só ele.</Note>
            {newRawToken && (
              <Note tone="ok" className="mt-2.5">
                <b>Novo token (salve agora, exibido uma única vez):</b>{' '}
                <Mono className="select-all font-bold">{newRawToken}</Mono>
              </Note>
            )}
            <div className="mt-3">
              <DetailList>
                <DetailItem label="Tokens ativos">
                  {activeTokens.length === 0 ? (
                    <span className="text-muted-foreground">Nenhum token ativo.</span>
                  ) : (
                    <div className="space-y-1">
                      {activeTokens.map((t) => (
                        <div key={t.id}>
                          <Mono>{t.tokenPrefix}••••••••</Mono> ({t.name}) · último uso:{' '}
                          {t.lastUsedAt ? formatDateTime(t.lastUsedAt) : 'nunca'} ·{' '}
                          <LinkButton onClick={() => handleRevokeToken(t.id)}>Revogar</LinkButton>
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="mt-2">
                    <Button type="button" variant="outline" size="sm" onClick={handleGenerateToken}>
                      Gerar novo token
                    </Button>
                  </div>
                </DetailItem>
              </DetailList>
            </div>
            <pre className="mt-3 overflow-x-auto rounded-md border bg-code px-3.5 py-3 font-mono text-xs leading-normal">
              {ciSnippet(p)}
            </pre>
          </PaddedCard>
        </>
      )}
    </>
  )
}

function ciSnippet(p: Project): string {
  const dotnetStep =
    p.eco === 'NuGet' ? '\n      # Em .NET sem packages.lock.json, rode dotnet restore antes do Trivy\n      - run: dotnet restore\n' : ''
  return `# .github/workflows/warden.yml
name: Warden
on:
  push:
    branches: [main]

jobs:
  inventario:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4${dotnetStep}
      - name: Gerar SBOM
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: fs
          format: cyclonedx
          output: sbom.json

      - name: Enviar inventário
        run: |
          curl -fsS -X POST http://localhost:3001/api/v1/ingest \\
            -H "Content-Type: application/json" \\
            -H "Authorization: Bearer \${{ secrets.WARDEN_TOKEN }}" \\
            -H "X-Commit: \${{ github.sha }}" \\
            --data-binary @sbom.json`
}
