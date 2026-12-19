import { addDays, daysAgo, daysUntil } from '@/lib/dates'
import type { Advisory, Finding, FindingStatus, Group, Project, Role, RoleAssignment, Severity, User } from '@/types/domain'

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  unknown: 'Unknown',
}

export const STATUS_LABEL: Record<FindingStatus, string> = {
  open: 'Open',
  resolved: 'Resolved',
  accepted: 'Risk accepted',
  na: 'Not applicable',
  withdrawn: 'Withdrawn',
}

export const ROLE_LABEL: Record<Role, string> = { admin: 'Admin', maintainer: 'Maintainer', reader: 'Reader' }

const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 }
const ROLE_RANK: Record<Role, number> = { reader: 1, maintainer: 2, admin: 3 }

// Default SLA and risk-acceptance expiration policy
const SLA_DAYS: Record<Severity | 'kev', number | null> = { kev: 7, critical: 15, high: 30, medium: 90, low: null, unknown: null }
const ACCEPTED_MAX_DAYS: Record<Severity | 'kev', number> = { kev: 30, critical: 30, high: 90, medium: 180, low: 180, unknown: 180 }

let liveProjects: Project[] = []
let liveGroups: Group[] = []
let liveAdvisories: Record<string, Advisory> = {}

export function setRuntimeCatalog(data: { projects: Project[]; groups: Group[]; advisories: Record<string, Advisory> }) {
  liveProjects = data.projects
  liveGroups = data.groups
  liveAdvisories = data.advisories
}

const FALLBACK_GROUP: Group = { id: 'default', name: 'Personal', compliance: 'Local pilot' }
const FALLBACK_ADVISORY: Advisory = {
  title: 'Advisory unavailable',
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

export const getUser = (id: string): User => ({
  id,
  initials: id.slice(0, 2).toUpperCase(),
  name: id,
  email: '',
  roles: [],
})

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

/** Findings that merit immediate attention: CISA KEV, overdue SLA, or production Critical/High. */
export function isPriorityFinding(f: Finding): boolean {
  if (f.status !== 'open') return false
  const a = getAdvisory(f.adv)
  if (a.kev) return true
  if (slaInfo(f)?.overdue) return true
  return !f.dev && (a.sev === 'critical' || a.sev === 'high')
}

export function maxAcceptDays(f: Finding): number {
  const a = getAdvisory(f.adv)
  return a.kev ? ACCEPTED_MAX_DAYS.kev : ACCEPTED_MAX_DAYS[a.sev]
}

/** Deterministic priority: KEV -> EPSS >= 10% + Critical/High in prod -> prod before dev -> severity -> EPSS */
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

export function roleIn(user: User, project: Project): ProjectRole | null {
  let best: ProjectRole | null = null
  for (const r of user.roles) {
    const hit =
      r.scope === 'org' ||
      (r.scope === 'group' && r.id === project.group) ||
      (r.scope === 'project' && r.id === project.id)
    if (hit && (!best || ROLE_RANK[r.role] > ROLE_RANK[best.role])) {
      const origin = r.scope === 'org' ? 'inherited from organization' : r.scope === 'group' ? 'inherited from group' : 'direct on project'
      best = { role: r.role, origin }
    }
  }
  return best
}

export const hasRole = (user: User, project: Project, min: Role) => {
  const r = roleIn(user, project)
  return !!r && ROLE_RANK[r.role] >= ROLE_RANK[min]
}

export const isAdmin = (user: User) => user.roles.some((r) => r.role === 'admin')
export const isMaintainerSomewhere = (user: User) => user.roles.some((r) => ROLE_RANK[r.role] >= ROLE_RANK.maintainer)
export const visibleProjects = (user: User, list: Project[] = liveProjects) => list.filter((p) => roleIn(user, p))

export function userScopeSummary(u: User): { role: Role; short: string } {
  const r = u.roles[0]
  if (!r || r.scope === 'org') return { role: r?.role ?? 'admin', short: `${ROLE_LABEL[r?.role ?? 'admin']} · Organization` }
  if (r.scope === 'group') return { role: r.role, short: `${ROLE_LABEL[r.role]} · ${getGroup(r.id).name}` }
  const count = visibleProjects(u).length
  return { role: r.role, short: `${ROLE_LABEL[r.role]} · ${count} ${count === 1 ? 'project' : 'projects'}` }
}

export function roleScopeLabel(r: RoleAssignment): string {
  if (r.scope === 'org') return 'Organization'
  return r.scope === 'group' ? `Group ${getGroup(r.id).name}` : `Project ${getProject(r.id).name}`
}

export const isStale = (p: Project) => (p.inventory ? daysAgo(p.inventory) > p.staleDays : false)

/** An inventory arrived but nothing in it was readable, usually because the repository has no lockfile. */
export const hasEmptyInventory = (p: Project) => Boolean(p.inventory) && !p.componentsCount

export const LOCKFILES_DOCS_URL =
  'https://github.com/gustmrg/warden/blob/main/docs/connecting-repositories.md#before-you-start-lockfiles'

export const GIT_CREDENTIALS_DOCS_URL =
  'https://github.com/gustmrg/warden/blob/main/docs/connecting-repositories.md#private-github-repositories'

export const CODING_AGENTS_DOCS_URL =
  'https://github.com/gustmrg/warden/blob/main/docs/deploy.md#automated-remediation-worker-optional'
