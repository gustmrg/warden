import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Chips,
  Empty,
  Field,
  ListCard,
  Mono,
  Muted,
  Note,
  PaddedCard,
  PageHeader,
  Row,
  RowSide,
  RowTitle,
  SectionTitle,
} from '@/components/page'
import { InventoryAge } from '@/components/inventory-age'
import { SeverityTag, Tag } from '@/components/tags'
import { createProjectApi } from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import { SEVERITY_LABEL, getAdvisory, isMaintainerSomewhere, isOverdue } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Project, Severity } from '@/types/domain'

export function ProjectsPage() {
  const { me, groups, projects, myProjects, loading, apiError, refresh } = useSession()
  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')
  const [repoRef, setRepoRef] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [createdToken, setCreatedToken] = useState<{ projectName: string; token: string } | null>(null)

  const visibleGroups = groups.filter((g) => myProjects.some((p) => p.group === g.id))

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault()
    const trimmed = name.trim()
    if (!trimmed) {
      toast.error('Informe o nome do projeto.')
      return
    }
    setSubmitting(true)
    try {
      const res = await createProjectApi({
        name: trimmed,
        repoRef: repoRef.trim() || undefined,
      })
      setCreatedToken({ projectName: res.project.name, token: res.ingestToken.token })
      setName('')
      setRepoRef('')
      setCreating(false)
      await refresh()
      toast.success(`Projeto "${res.project.name}" criado`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Erro ao criar projeto')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Projetos"
        sub={`1 repositório = 1 projeto. Você enxerga ${myProjects.length} de ${projects.length} projetos da organização.`}
        actions={
          isMaintainerSomewhere(me) && (
            <Button size="lg" onClick={() => setCreating((v) => !v)}>
              {creating ? 'Fechar' : 'Novo projeto'}
            </Button>
          )
        }
      />

      {apiError && (
        <Note tone="warn" className="mb-4">
          Não foi possível conectar à API ({apiError}).
        </Note>
      )}

      {creating && (
        <PaddedCard className="mb-4">
          <form onSubmit={handleCreate} className="space-y-3">
            <div className="grid grid-cols-2 gap-3 max-md:grid-cols-1">
              <Field label="Nome do projeto" htmlFor="new-project-name">
                <Input
                  id="new-project-name"
                  autoFocus
                  placeholder="ex.: minha-api"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </Field>
              <Field label="Repositório (opcional)" htmlFor="new-project-repo">
                <Input
                  id="new-project-repo"
                  placeholder="ex.: usuario/minha-api"
                  value={repoRef}
                  onChange={(e) => setRepoRef(e.target.value)}
                />
              </Field>
            </div>
            <div className="flex gap-2">
              <Button type="submit" size="lg" disabled={submitting}>
                {submitting ? 'Criando...' : 'Criar e gerar token'}
              </Button>
              <Button type="button" variant="outline" size="lg" onClick={() => setCreating(false)}>
                Cancelar
              </Button>
            </div>
          </form>
        </PaddedCard>
      )}

      {createdToken && (
        <PaddedCard className="mb-4">
          <Note tone="ok">
            <b>Token gerado para {createdToken.projectName}</b> (exibido apenas uma vez):{' '}
            <Mono className="select-all font-bold">{createdToken.token}</Mono>
          </Note>
          <p className="mt-2 text-xs text-muted-foreground">
            Para enviar o primeiro inventário a partir do seu repositório local:
          </p>
          <pre className="mt-1.5 overflow-x-auto rounded-md border bg-code px-3.5 py-3 font-mono text-xs leading-normal">
{`docker run --rm -v "$PWD":/src aquasec/trivy fs --format cyclonedx --output /src/sbom.json /src
curl -fsS -X POST http://localhost:3001/api/v1/ingest \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer ${createdToken.token}" \\
  -H "X-Commit: $(git rev-parse HEAD)" \\
  --data-binary @sbom.json`}
          </pre>
          <Button variant="outline" size="sm" className="mt-2.5" onClick={() => setCreatedToken(null)}>
            Entendi, fechar
          </Button>
        </PaddedCard>
      )}

      {loading ? (
        <ListCard>
          <Empty>Carregando projetos...</Empty>
        </ListCard>
      ) : visibleGroups.length === 0 ? (
        <ListCard>
          <Empty>Nenhum projeto cadastrado ainda. Clique em "Novo projeto" para começar.</Empty>
        </ListCard>
      ) : (
        visibleGroups.map((g) => (
          <section key={g.id}>
            <SectionTitle>
              {g.name} <span className="text-[12.5px] font-normal text-muted-foreground">· {g.compliance}</span>
            </SectionTitle>
            <ListCard>
              {myProjects
                .filter((p) => p.group === g.id)
                .map((p) => (
                  <ProjectRow key={p.id} project={p} />
                ))}
            </ListCard>
          </section>
        ))
      )}
    </>
  )
}

function ProjectRow({ project: p }: { project: Project }) {
  const { findings } = useSession()
  const open = findings.filter((f) => f.project === p.id && f.status === 'open')
  const overdue = open.filter(isOverdue).length
  const counts = (Object.keys(SEVERITY_LABEL) as Severity[])
    .map((sev) => [sev, open.filter((f) => getAdvisory(f.adv).sev === sev).length] as const)
    .filter(([, n]) => n > 0)

  return (
    <Row to={`/projetos/${p.id}`}>
      <div className="min-w-0 flex-1">
        <RowTitle>{p.name}</RowTitle>
        <Muted>
          {p.eco} · {p.provider} · {p.mode === 'push' ? 'Via CI (nível 1)' : 'Acesso direto (nível 3)'} · a cada {p.interval}h
          {p.componentsCount ? ` · ${p.componentsCount} componentes` : ''}
        </Muted>
        <Chips className="mt-1.5">
          {!p.inventory ? (
            <Tag tone="muted">Aguardando primeiro SBOM</Tag>
          ) : counts.length ? (
            counts.map(([sev, n]) => (
              <SeverityTag key={sev} sev={sev} compact>
                {n} {SEVERITY_LABEL[sev].toLowerCase()}
              </SeverityTag>
            ))
          ) : (
            <Tag tone="ok">Sem vulnerabilidades abertas</Tag>
          )}
          {overdue > 0 && <Tag tone="danger">{overdue} SLA vencido</Tag>}
        </Chips>
      </div>
      <RowSide>
        <div>
          Inventário: <InventoryAge project={p} />
        </div>
        <div>Fontes: {formatDateTime(p.lastEvaluatedAt)}</div>
      </RowSide>
    </Row>
  )
}
