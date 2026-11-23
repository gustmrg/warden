import { advisories, groups, projects, users } from '@/mocks/data'
import { addDays, daysAgo, daysUntil } from '@/lib/dates'
import type { Finding, FindingStatus, Project, Role, RoleAssignment, Severity, User } from '@/types/domain'

export const SEVERITY_LABEL: Record<Severity, string> = { critical: 'Crítica', high: 'Alta', medium: 'Média', low: 'Baixa' }
export const STATUS_LABEL: Record<FindingStatus, string> = { open: 'Aberta', resolved: 'Resolvida', accepted: 'Risco aceito', na: 'Não se aplica' }
export const ROLE_LABEL: Record<Role, string> = { admin: 'Admin', maintainer: 'Mantenedor', reader: 'Leitor' }

const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 }
const ROLE_RANK: Record<Role, number> = { reader: 1, maintainer: 2, admin: 3 }

// Política padrão de SLA e expiração de risco aceito (docs/projeto.md §3)
const SLA_DAYS: Record<Severity | 'kev', number | null> = { kev: 7, critical: 15, high: 30, medium: 90, low: null }
const ACCEPTED_MAX_DAYS: Record<Severity | 'kev', number> = { kev: 30, critical: 30, high: 90, medium: 180, low: 180 }

function byId<T extends { id: string }>(list: T[], id: string): T {
  const item = list.find(x => x.id === id)
  if (!item) throw new Error(`Registro não encontrado: ${id}`)
  return item
}

export const getProject = (id: string) => byId(projects, id)
export const getGroup = (id: string) => byId(groups, id)
export const getUser = (id: string) => byId(users, id)
export const getAdvisory = (id: string) => advisories[id]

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
  return best
}

export const hasRole = (user: User, project: Project, min: Role) => {
  const r = roleIn(user, project)
  return !!r && ROLE_RANK[r.role] >= ROLE_RANK[min]
}

export const isAdmin = (user: User) => user.roles.some(r => r.role === 'admin')
export const isMaintainerSomewhere = (user: User) => user.roles.some(r => ROLE_RANK[r.role] >= ROLE_RANK.maintainer)
export const visibleProjects = (user: User) => projects.filter(p => roleIn(user, p))

/** Papel principal do usuário e um rótulo curto com o escopo ("Mantenedor · Banco Aurora"). */
export function userScopeSummary(u: User): { role: Role; short: string } {
  const r = u.roles[0]
  if (r.scope === 'org') return { role: r.role, short: `${ROLE_LABEL[r.role]} · Organização` }
  if (r.scope === 'group') return { role: r.role, short: `${ROLE_LABEL[r.role]} · ${getGroup(r.id).name}` }
  const count = visibleProjects(u).length
  return { role: r.role, short: `${ROLE_LABEL[r.role]} · ${count} ${count === 1 ? 'projeto' : 'projetos'}` }
}

export function roleScopeLabel(r: RoleAssignment): string {
  if (r.scope === 'org') return 'Organização'
  return r.scope === 'group' ? `Grupo ${getGroup(r.id).name}` : `Projeto ${getProject(r.id).name}`
}

export const isStale = (p: Project) => daysAgo(p.inventory) > p.staleDays
