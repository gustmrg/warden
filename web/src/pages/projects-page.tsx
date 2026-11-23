import { useState, type FormEvent, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router'
import { SearchIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ALL, FilterSelect } from '@/components/filter-select'
import { Chips, Empty, Field, Mono, Note, PaddedCard, PageHeader } from '@/components/page'
import { InventoryAge } from '@/components/inventory-age'
import { SeverityTag, Tag } from '@/components/tags'
import { createProjectApi } from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import { SEVERITY_LABEL, getAdvisory, getGroup, isMaintainerSomewhere, isOverdue } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Project, Severity } from '@/types/domain'

export function ProjectsPage() {
  const { me, groups, projects, myProjects, loading, apiError, refresh } = useSession()
  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')
  const [repoRef, setRepoRef] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [createdToken, setCreatedToken] = useState<{ projectName: string; token: string } | null>(null)
  const [search, setSearch] = useState('')
  const [groupFilter, setGroupFilter] = useState(ALL)

  const visibleGroups = groups.filter((g) => myProjects.some((p) => p.group === g.id))

  const q = search.trim().toLowerCase()
  const filteredProjects = myProjects.filter((p) => {
    if (groupFilter !== ALL && p.group !== groupFilter) return false
    if (q) {
      const hay = `${p.name} ${p.repoRef ?? ''} ${p.eco} ${getGroup(p.group).name}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })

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

      {myProjects.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <div className="relative min-w-47.5 flex-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              type="search"
              aria-label="Buscar projeto"
              placeholder="Buscar por nome, repositório ou ecossistema"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="pl-8"
            />
          </div>
          {visibleGroups.length > 1 && (
            <FilterSelect
              label="Cliente"
              value={groupFilter}
              onChange={setGroupFilter}
              options={[[ALL, 'Todos os clientes'], ...visibleGroups.map((g) => [g.id, g.name] as [string, string])]}
            />
          )}
        </div>
      )}

      <Card className="gap-0 overflow-hidden py-0">
        {loading ? (
          <Empty>Carregando projetos...</Empty>
        ) : myProjects.length === 0 ? (
          <Empty>Nenhum projeto cadastrado ainda. Clique em "Novo projeto" para começar.</Empty>
        ) : filteredProjects.length === 0 ? (
          <Empty>Nenhum projeto encontrado com esses filtros.</Empty>
        ) : (
          <Table className="text-[13px]">
            <TableHeader className="bg-subtle">
              <TableRow className="hover:bg-transparent">
                <Th>Projeto</Th>
                <Th>Cliente</Th>
                <Th>Ecossistema</Th>
                <Th>Coleta</Th>
                <Th numeric>Componentes</Th>
                <Th>Vulnerabilidades</Th>
                <Th>Inventário</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredProjects.map((p) => (
                <ProjectTableRow key={p.id} project={p} />
              ))}
            </TableBody>
          </Table>
        )}
      </Card>
    </>
  )
}

function Th({ children, numeric }: { children: ReactNode; numeric?: boolean }) {
  return (
    <TableHead
      className={`h-auto px-3.5 py-2.5 text-[11.5px] font-semibold tracking-wide text-muted-foreground uppercase ${numeric ? 'text-right' : ''}`}
    >
      {children}
    </TableHead>
  )
}

function ProjectTableRow({ project: p }: { project: Project }) {
  const { findings } = useSession()
  const navigate = useNavigate()
  const open = findings.filter((f) => f.project === p.id && f.status === 'open')
  const overdue = open.filter(isOverdue).length
  const counts = (Object.keys(SEVERITY_LABEL) as Severity[])
    .map((sev) => [sev, open.filter((f) => getAdvisory(f.adv).sev === sev).length] as const)
    .filter(([, n]) => n > 0)

  return (
    <TableRow
      onClick={() => navigate(`/projetos/${p.id}`)}
      className="cursor-pointer transition-colors hover:bg-hover"
    >
      <TableCell className="px-3.5 py-3">
        <Link
          to={`/projetos/${p.id}`}
          onClick={(e) => e.stopPropagation()}
          className="font-semibold text-foreground hover:text-primary hover:underline"
        >
          {p.name}
        </Link>
        {p.repoRef && <div className="mt-0.5 font-mono text-[11.5px] text-muted-foreground">{p.repoRef}</div>}
      </TableCell>
      <TableCell className="px-3.5 py-3 text-muted-foreground">{getGroup(p.group).name}</TableCell>
      <TableCell className="px-3.5 py-3">
        {p.eco && p.eco !== '—' ? <Tag tone="muted">{p.eco}</Tag> : <span className="text-muted-foreground">—</span>}
      </TableCell>
      <TableCell className="px-3.5 py-3">
        <div className="font-medium">{p.mode === 'push' ? 'Push (CI)' : 'Pull'}</div>
        <div className="text-[11.5px] text-muted-foreground">a cada {p.interval}h</div>
      </TableCell>
      <TableCell className="px-3.5 py-3 text-right font-mono tabular-nums text-muted-foreground">
        {p.componentsCount ? p.componentsCount : '—'}
      </TableCell>
      <TableCell className="px-3.5 py-3">
        <Chips>
          {!p.inventory ? (
            <Tag tone="muted">Aguardando SBOM</Tag>
          ) : counts.length ? (
            counts.map(([sev, n]) => (
              <SeverityTag key={sev} sev={sev} compact>
                {n} {SEVERITY_LABEL[sev].toLowerCase()}
              </SeverityTag>
            ))
          ) : (
            <Tag tone="ok">Limpo</Tag>
          )}
          {overdue > 0 && <Tag tone="danger">{overdue} SLA vencido</Tag>}
        </Chips>
      </TableCell>
      <TableCell className="px-3.5 py-3">
        <div>
          <InventoryAge project={p} />
        </div>
        <div className="text-[11.5px] text-muted-foreground" title="Última consulta às fontes (OSV/KEV/EPSS)">
          Fontes: {formatDateTime(p.lastEvaluatedAt)}
        </div>
      </TableCell>
    </TableRow>
  )
}
