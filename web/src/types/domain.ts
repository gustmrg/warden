export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'
export type FindingStatus = 'open' | 'resolved' | 'accepted' | 'na' | 'withdrawn'
export type Role = 'admin' | 'maintainer' | 'reader'
export type Ecosystem = string
export type Provider = 'GitHub' | 'GitLab'
export type CollectMode = 'push' | 'pull'

export interface Group {
  id: string
  name: string
  compliance: string
}

export interface Project {
  id: string
  group: string
  name: string
  eco: Ecosystem
  provider: Provider
  mode: CollectMode
  interval: 6 | 12 | 24
  owner: string
  inventory: string
  commit: string
  privatePatterns: string
  staleDays: number
  repoRef?: string | null
  lastEvaluatedAt?: string | null
  componentsCount?: number
}

export type RoleAssignment =
  | { role: Role; scope: 'org' }
  | { role: Role; scope: 'group' | 'project'; id: string }

export interface User {
  id: string
  initials: string
  name: string
  email: string
  roles: RoleAssignment[]
}

export interface Advisory {
  title: string
  sev: Severity
  cvss: number | null
  epss: number
  kev: boolean
  published: string
  aliases: string[]
  text: string
  sourceUrl?: string | null
}

export interface AuditEvent {
  date: string
  text: string
}

export interface Finding {
  id: string
  project: string
  adv: string
  pkg: string
  eco?: Ecosystem
  ver: string
  fix: string
  direct: boolean
  dev: boolean
  via: string | null
  manifest: string
  ticket: string | null
  status: FindingStatus
  seen: string
  resolved?: string
  by?: string
  expires?: string
  why?: string
  events: AuditEvent[]
}

/** [nome, versão, direta, dev] */
export type CleanDependency = [string, string, boolean, boolean]

export interface ProjectDependency {
  purl: string
  ecosystem: string
  name: string
  version: string
  isDirect: boolean
  isDev: boolean
  manifestPath: string
  introducedBy: string | null
  affected: boolean
}

export interface ProjectToken {
  id: string
  name: string
  tokenPrefix: string
  lastUsedAt: string | null
  revokedAt: string | null
  createdAt: string
}

export type ChannelType = 'discord'
export type RuleSeverity = Exclude<Severity, 'unknown'>

export interface AlertChannel {
  id: string
  type: ChannelType
  name: string
  targetHint: string
  createdAt: string
}

export interface AlertRule {
  id: string
  /** null = organization default; project rules override the defaults */
  projectId: string | null
  channelId: string
  minSeverity: RuleSeverity
  includeKev: boolean
  includeDev: boolean
  notifyOnboarding: boolean
  createdAt: string
}

export interface Source {
  name: string
  role: string
  sync: string
  info: string
  synced?: boolean
  /** Quando o Warden consulta a fonte (as fontes são consultadas sob demanda, não sincronizadas). */
  trigger?: string
  /** Fonte consultada só como fallback: nunca ter sido usada é normal. */
  fallback?: boolean
}

export interface LeakedSecret {
  project: string
  rule: string
  file: string
  masked: string
  commit: string
  active: 'Active' | 'Unverified'
  seen: string
}
