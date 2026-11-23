import { users } from '@/mocks/data'
import { addDays, daysAgo, daysUntil } from '@/lib/dates'
import type { Advisory, Finding, FindingStatus, Group, Project, Role, RoleAssignment, Severity, User } from '@/types/domain'

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Crítica',
  high: 'Alta',
  medium: 'Média',
  low: 'Baixa',
  unknown: 'Desconhecida',
}

export const STATUS_LABEL: Record<FindingStatus, string> = {
  open: 'Aberta',
  resolved: 'Resolvida',
  accepted: 'Risco aceito',
  na: 'Não se aplica',
  withdrawn: 'Retirada',
}

export const ROLE_LABEL: Record<Role, string> = { admin: 'Admin', maintainer: 'Mantenedor', reader: 'Leitor' }

const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 }
const ROLE_RANK: Record<Role, number> = { reader: 1, maintainer: 2, admin: 3 }

// Política padrão de SLA e expiração de risco aceito (docs/projeto.md §3)
const SLA_DAYS: Record<Severity | 'kev', number | null> = { kev: 7, critical: 15, high: 30, medium: 90, low: null, unknown: null }
const ACCEPTED_MAX_DAYS: Record<Severity | 'kev', number> = { kev: 30, critical: 30, high: 90, medium: 180, low: 180, unknown: 180 }

// Catálogo em memória sincronizado com os dados reais da API pelo SessionProvider
let liveProjects: Project[] = []
let liveGroups: Group[] = []
let liveAdvisories: Record<string, Advisory> = {}

export function setRuntimeCatalog(data: { projects: Project[]; groups: Group[]; advisories: Record<string, Advisory> }) {
  liveProjects = data.projects
  liveGroups = data.groups
  liveAdvisories = data.advisories
}

const FALLBACK_GROUP: Group = { id: 'default', name: 'Pessoal', compliance: 'Piloto local' }
const FALLBACK_ADVISORY: Advisory = {
  title: 'Aviso indisponível',
  sev: 'unknown',
  cvss: null,
  epss: 0,
  kev: false,
  published: '',
  aliases: [],
  text: '',
}

export const getProject = (id: string): Project =>
  liveProjects.find((x) => x.id === id) ?? {
    id,
    group: 'default',
    name: id,
    eco: '—',
    provider: 'GitHub',
    mode: 'push',
    interval: 12,
    owner: 'ana',
    inventory: '',
    commit: '—',
    privatePatterns: '',
    staleDays: 14,
  }

export const getGroup = (id: string): Group => liveGroups.find((x) => x.id === id) ?? FALLBACK_GROUP

export const getUser = (id: string): User =>
  users.find((x) => x.id === id) ?? {
    id,
    initials: id.slice(0, 2).toUpperCase(),
    name: id,
    email: '',
    roles: [{ role: 'admin', scope: 'org' }],
  }

export const getAdvisory = (id: string): Advisory => liveAdvisories[id] ?? { ...FALLBACK_ADVISORY, title: id }

export interface SlaInfo {
  days: number
  due: string
  left: number
  overdue: boolean
  soon: boolean
}

export function slaInfo(f: Finding): SlaInfo | null {
  if (f.dev) return null
  const a = getAdvisory(f.adv)
  const days = a.kev ? SLA_DAYS.kev : SLA_DAYS[a.sev]
  if (!days) return null
  const due = addDays(f.seen, days)
  const left = daysUntil(due)
  return { days, due, left, overdue: left < 0, soon: left >= 0 && left <= 5 }
}

export const isOverdue = (f: Finding) => slaInfo(f)?.overdue ?? false

export function maxAcceptDays(f: Finding): number {
  const a = getAdvisory(f.adv)
  return a.kev ? ACCEPTED_MAX_DAYS.kev : ACCEPTED_MAX_DAYS[a.sev]
}

/** Priorização determinística (docs/projeto.md §6): KEV → EPSS ≥ 10% + Crítica/Alta em produção → produção antes de dev → severidade → EPSS */
export function byPriority(a: Finding, b: Finding): number {
  const x = getAdvisory(a.adv)
  const y = getAdvisory(b.adv)
  const hot = (f: Finding, adv: typeof x) => (!f.dev && adv.epss >= 0.1 && SEVERITY_RANK[adv.sev] >= 3 ? 1 : 0)
  return (
    Number(y.kev) - Number(x.kev) ||
    hot(b, y) - hot(a, x) ||
    Number(a.dev) - Number(b.dev) ||
    SEVERITY_RANK[y.sev] - SEVERITY_RANK[x.sev] ||
    y.epss - x.epss
  )
}

export interface ProjectRole {
  role: Role
  origin: string
}

/** Papel efetivo do usuário no projeto: o maior entre organização, grupo e projeto. */
export function roleIn(user: User, project: Project): ProjectRole | null {
  let best: ProjectRole | null = null
  for (const r of user.roles) {
    const hit =
      r.scope === 'org' ||
      (r.scope === 'group' && r.id === project.group) ||
      (r.scope === 'project' && r.id === project.id)
    if (hit && (!best || ROLE_RANK[r.role] > ROLE_RANK[best.role])) {
      const origin = r.scope === 'org' ? 'herdado da organização' : r.scope === 'group' ? 'herdado do grupo' : 'direto no projeto'
      best = { role: r.role, origin }
    }
  }
  // No piloto (sem auth/permissões reais no back-end), garante acesso de mantenedor aos projetos reais da API
  return best ?? { role: 'maintainer', origin: 'piloto local' }
}

export const hasRole = (user: User, project: Project, min: Role) => {
  const r = roleIn(user, project)
  return !!r && ROLE_RANK[r.role] >= ROLE_RANK[min]
}

export const isAdmin = (user: User) => user.roles.some((r) => r.role === 'admin')
export const isMaintainerSomewhere = (user: User) => user.roles.some((r) => ROLE_RANK[r.role] >= ROLE_RANK.maintainer)
export const visibleProjects = (user: User, list: Project[] = liveProjects) => list.filter((p) => roleIn(user, p))

/** Papel principal do usuário e um rótulo curto com o escopo ("Mantenedor · Banco Aurora"). */
export function userScopeSummary(u: User): { role: Role; short: string } {
  const r = u.roles[0]
  if (!r || r.scope === 'org') return { role: r?.role ?? 'admin', short: `${ROLE_LABEL[r?.role ?? 'admin']} · Organização` }
  if (r.scope === 'group') return { role: r.role, short: `${ROLE_LABEL[r.role]} · ${getGroup(r.id).name}` }
  const count = visibleProjects(u).length
  return { role: r.role, short: `${ROLE_LABEL[r.role]} · ${count} ${count === 1 ? 'projeto' : 'projetos'}` }
}

export function roleScopeLabel(r: RoleAssignment): string {
  if (r.scope === 'org') return 'Organização'
  return r.scope === 'group' ? `Grupo ${getGroup(r.id).name}` : `Projeto ${getProject(r.id).name}`
}

export const isStale = (p: Project) => (p.inventory ? daysAgo(p.inventory) > p.staleDays : false)
