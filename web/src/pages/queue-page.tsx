import { useLocation, useSearchParams } from 'react-router'
import { SearchIcon } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { ALL, FilterSelect } from '@/components/filter-select'
import { FindingRow } from '@/components/finding-row'
import { Empty, ListCard, Note, PageHeader, Stat, Stats } from '@/components/page'
import { SEVERITY_LABEL, STATUS_LABEL, byPriority, getAdvisory, getProject, isStale, slaInfo } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Finding } from '@/types/domain'

const DEFAULT_FILTERS = { q: '', group: ALL, sev: ALL, scope: ALL, sla: ALL, status: 'open' }
type Filters = typeof DEFAULT_FILTERS

function readFilters(params: URLSearchParams): Filters {
  const f = { ...DEFAULT_FILTERS }
  for (const key of Object.keys(f) as (keyof Filters)[]) f[key] = params.get(key) ?? f[key]
  return f
}

function matches(x: Finding, f: Filters, q: string): boolean {
  const a = getAdvisory(x.adv)
  const p = getProject(x.project)
  const sla = slaInfo(x)
  const open = x.status === 'open'
  if (f.group !== ALL && p.group !== f.group) return false
  if (f.sev !== ALL && a.sev !== f.sev) return false
  if (f.status !== ALL && x.status !== f.status) return false
  if (f.scope === 'prod' && x.dev) return false
  if (f.scope === 'dev' && !x.dev) return false
  if (f.sla === 'overdue' && !(open && sla?.overdue)) return false
  if (f.sla === 'soon' && !(open && (sla?.overdue || sla?.soon))) return false
  if (q && ![x.pkg, x.adv, a.title, p.name, x.via ?? '', x.manifest].some((s) => s.toLowerCase().includes(q))) return false
  return true
}

export function QueuePage() {
  const { groups, myFindings, myProjects, loading, apiError } = useSession()
  const { pathname, search } = useLocation()
  const [params, setParams] = useSearchParams()
  const filters = readFilters(params)
  const from = [{ label: 'Fila de correção', to: pathname + search }]

  const setFilter = (key: keyof Filters, value: string) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (value === DEFAULT_FILTERS[key]) next.delete(key)
        else next.set(key, value)
        return next
      },
      { replace: true },
    )

  const open = myFindings.filter((f) => f.status === 'open')
  const kev = open.filter((f) => getAdvisory(f.adv).kev).length
  const overdue = open.filter((f) => slaInfo(f)?.overdue).length
  const critical = open.filter((f) => getAdvisory(f.adv).sev === 'critical').length
  const stale = myProjects.filter(isStale).length
  const myGroups = groups.filter((g) => myProjects.some((p) => p.group === g.id))

  const q = filters.q.trim().toLowerCase()
  const list = myFindings.filter((x) => matches(x, filters, q)).sort(byPriority)

  return (
    <>
      <PageHeader
        title="Fila de correção"
        sub="Ordenada por exploração ativa (KEV), risco em produção (EPSS + severidade) e dependências de dev ao final."
      />
      {apiError && (
        <Note tone="warn" className="mb-4">
          Não foi possível conectar à API ({apiError}). Verifique se o back-end está rodando em <code className="font-mono">http://localhost:3001</code>.
        </Note>
      )}
      <Stats>
        <Stat value={open.length} label="Abertas" />
        <Stat value={kev} label="No CISA KEV" tone={kev ? 'danger' : 'default'} />
        <Stat value={overdue} label="SLA vencido" tone={overdue ? 'danger' : 'default'} />
        <Stat value={critical} label="Críticas" tone={critical ? 'danger' : 'default'} />
        <Stat value={stale} label="Inventário obsoleto" tone={stale ? 'warn' : 'default'} />
      </Stats>

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative min-w-47.5 flex-1">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="search"
            aria-label="Buscar"
            placeholder="Buscar pacote, CVE ou projeto"
            value={filters.q}
            onChange={(e) => setFilter('q', e.target.value)}
            className="pl-8"
          />
        </div>
        <FilterSelect
          label="Cliente"
          value={filters.group}
          onChange={(v) => setFilter('group', v)}
          options={[[ALL, 'Todos os clientes'], ...myGroups.map((g) => [g.id, g.name] as [string, string])]}
        />
        <FilterSelect
          label="Severidade"
          value={filters.sev}
          onChange={(v) => setFilter('sev', v)}
          options={[[ALL, 'Toda severidade'], ...Object.entries(SEVERITY_LABEL)]}
        />
        <FilterSelect
          label="Escopo"
          value={filters.scope}
          onChange={(v) => setFilter('scope', v)}
          options={[
            [ALL, 'Prod e dev'],
            ['prod', 'Só produção'],
            ['dev', 'Só dev'],
          ]}
        />
        <FilterSelect
          label="SLA"
          value={filters.sla}
          onChange={(v) => setFilter('sla', v)}
          options={[
            [ALL, 'Todo SLA'],
            ['overdue', 'SLA vencido'],
            ['soon', 'Vencido ou ≤ 5d'],
          ]}
        />
        <FilterSelect
          label="Status"
          value={filters.status}
          onChange={(v) => setFilter('status', v)}
          options={[[ALL, 'Todo status'], ...Object.entries(STATUS_LABEL)]}
        />
      </div>

      <ListCard>
        {loading ? (
          <Empty>Carregando vulnerabilidades...</Empty>
        ) : list.length ? (
          list.map((f) => <FindingRow key={f.id} finding={f} showProject showOpenStatus={filters.status !== 'open'} from={from} />)
        ) : (
          <Empty>Nenhuma vulnerabilidade encontrada com esses filtros.</Empty>
        )}
      </ListCard>
    </>
  )
}
