import { useState, type FormEvent } from 'react'
import { z } from 'zod'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { DetailItem, DetailList, Field, LinkButton, Mono, Note, PaddedCard, SectionTitle } from '@/components/page'
import { FilterSelect } from '@/components/filter-select'
import { SoonTag } from '@/components/tags'
import { groups, users } from '@/mocks/data'
import { relativeDay } from '@/lib/dates'
import { simulateAction } from '@/lib/simulate'
import type { CollectMode, Project } from '@/types/domain'

interface ConfigForm {
  analyzeDependencies: boolean
  mode: CollectMode
  readScope: string
  frequency: string
  privatePatterns: string
  owner: string
  staleDays: string
  group: string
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
  readScope: 'deps',
  frequency: String(p.interval),
  privatePatterns: p.privatePatterns,
  owner: p.owner,
  staleDays: String(p.staleDays),
  group: p.group,
})

/**
 * Configuração do projeto. Sem API ainda: salvar só atualiza o estado desta tela
 * (alterações se perdem ao trocar de aba ou recarregar).
 */
export function ConfigTab({ project: p }: { project: Project }) {
  const [saved, setSaved] = useState<ConfigForm>(() => fromProject(p))
  const [form, setForm] = useState<ConfigForm>(saved)
  const [staleDaysError, setStaleDaysError] = useState<string>()

  const dirty = (Object.keys(form) as (keyof ConfigForm)[]).some(k => form[k] !== saved[k])
  const set = <K extends keyof ConfigForm>(key: K, value: ConfigForm[K]) => setForm(f => ({ ...f, [key]: value }))
  const mode = form.mode

  const save = (e: FormEvent) => {
    e.preventDefault()
    const result = configSchema.safeParse(form)
    if (!result.success) {
      setStaleDaysError(result.error.issues.find(i => i.path[0] === 'staleDays')?.message)
      return
    }
    const next = { ...form, privatePatterns: result.data.privatePatterns, staleDays: String(result.data.staleDays) }
    setSaved(next)
    setForm(next)
    setStaleDaysError(undefined)
    toast.success('Configurações salvas (simulado)')
  }

  const discard = () => {
    setForm(saved)
    setStaleDaysError(undefined)
  }

  return (
    <>
      <PaddedCard>
        <form onSubmit={save} noValidate>
          <Field label="O que analisar">
            <div className="flex flex-wrap gap-4">
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-[13.5px]">
                <Checkbox checked={form.analyzeDependencies} onCheckedChange={v => set('analyzeDependencies', v === true)} />{' '}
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
              onChange={v => set('mode', v as CollectMode)}
              options={[
                ['push', 'Via CI — sem acesso ao código'],
                ['pull', 'Acesso direto ao repositório'],
              ]}
            />
          </Field>
          {mode === 'pull' && (
            <Field label="Escopo de leitura" htmlFor="read-scope">
              <FilterSelect
                id="read-scope"
                label="Escopo de leitura"
                value={form.readScope}
                onChange={v => set('readScope', v)}
                options={[
                  ['deps', 'Só arquivos de dependências'],
                  ['full', 'Repositório completo'],
                ]}
              />
            </Field>
          )}
          <Field label="Frequência da reavaliação" htmlFor="frequency">
            <FilterSelect
              id="frequency"
              label="Frequência da reavaliação"
              value={form.frequency}
              onChange={v => set('frequency', v)}
              options={[
                ['6', '6 horas'],
                ['12', '12 horas'],
                ['24', '24 horas'],
              ]}
            />
          </Field>
          <Field label="Prefixos de pacotes privados ignorados na API do OSV" htmlFor="private-patterns">
            <Input id="private-patterns" value={form.privatePatterns} onChange={e => set('privatePatterns', e.target.value)} />
          </Field>
          <Field label="Responsável" htmlFor="owner">
            <FilterSelect id="owner" label="Responsável" value={form.owner} onChange={v => set('owner', v)} options={users.map(u => [u.id, u.name])} />
          </Field>
          <Field label="Alertar inventário obsoleto após (dias)" htmlFor="stale-days">
            <Input
              id="stale-days"
              type="number"
              min={1}
              max={365}
              value={form.staleDays}
              onChange={e => set('staleDays', e.target.value)}
              aria-invalid={!!staleDaysError}
              className="w-32"
            />
            {staleDaysError && <p className="mt-1.25 text-[11.5px] text-danger-text">{staleDaysError}</p>}
          </Field>
          <Field label="Cliente (grupo)" htmlFor="group">
            <FilterSelect id="group" label="Cliente (grupo)" value={form.group} onChange={v => set('group', v)} options={groups.map(g => [g.id, g.name])} />
          </Field>

          <div className="flex flex-wrap items-center gap-2 border-t pt-4">
            <Button type="submit" size="lg" disabled={!dirty}>
              Salvar alterações
            </Button>
            <Button type="button" variant="outline" size="lg" disabled={!dirty} onClick={discard}>
              Descartar
            </Button>
            {dirty && <span className="text-xs text-muted-foreground">Há alterações não salvas.</span>}
          </div>
        </form>
      </PaddedCard>

      {mode === 'push' ? (
        <>
          <SectionTitle>Envio pelo CI ({p.provider === 'GitHub' ? 'GitHub Actions' : 'GitLab CI'})</SectionTitle>
          <PaddedCard>
            <Note>Neste modo não temos acesso ao repositório. O CI gera a lista de componentes e envia só ela.</Note>
            <DetailList>
              <DetailItem label="Token do projeto">
                <Mono>wdn_••••••••••••k3Qd</Mono> · último uso {relativeDay(p.inventory)} ·{' '}
                <LinkButton onClick={simulateAction}>Rotacionar</LinkButton> · <LinkButton onClick={simulateAction}>Revogar</LinkButton>
              </DetailItem>
            </DetailList>
            <pre className="mt-2.5 overflow-x-auto rounded-md border bg-code px-3.5 py-3 font-mono text-xs leading-normal">{ciSnippet(p)}</pre>
          </PaddedCard>
        </>
      ) : (
        <>
          <SectionTitle>Conexão com {p.provider}</SectionTitle>
          <PaddedCard>
            <Note tone="warn">
              A credencial permite ler o repositório inteiro, qualquer que seja o escopo escolhido acima. O escopo é uma regra do Warden, não
              uma restrição do {p.provider}.
            </Note>
            <DetailList>
              <DetailItem label="Repositório">
                <Mono>{`${p.provider === 'GitHub' ? 'seguradora-vertice' : 'banco-aurora'}/${p.name}`}</Mono>
              </DetailItem>
              <DetailItem label="Credencial">
                {p.provider === 'GitHub' ? 'GitHub App instalada neste repositório' : 'Project access token (read_repository), expira em 14/03/2027'}
              </DetailItem>
              <DetailItem label="Arquivos lidos">
                <Mono>{p.eco === 'Maven' ? 'pom.xml' : 'package.json, package-lock.json'}</Mono>
              </DetailItem>
            </DetailList>
          </PaddedCard>
        </>
      )}
    </>
  )
}

function ciSnippet(p: Project): string {
  if (p.provider === 'GitLab') {
    return `# .gitlab-ci.yml (job adicionado ao pipeline existente)
warden:
  stage: test
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    - trivy fs --format cyclonedx --output sbom.json .
    - curl -fsS -X POST https://warden.exemplo.dev/api/v1/ingest
        -H "Authorization: Bearer $WARDEN_TOKEN"
        -H "X-Commit: $CI_COMMIT_SHA"
        --data-binary @sbom.json`
  }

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
        uses: aquasecurity/trivy-action@master   # em produção, fixar por SHA
        with:
          scan-type: fs
          format: cyclonedx
          output: sbom.json

      - name: Enviar inventário
        run: |
          curl -fsS -X POST https://warden.exemplo.dev/api/v1/ingest \\
            -H "Authorization: Bearer \${{ secrets.WARDEN_TOKEN }}" \\
            -H "X-Commit: \${{ github.sha }}" \\
            --data-binary @sbom.json`
}
