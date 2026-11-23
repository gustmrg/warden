export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type FindingStatus = 'open' | 'resolved' | 'accepted' | 'na'
export type Role = 'admin' | 'maintainer' | 'reader'
export type Ecosystem = 'NuGet' | 'npm' | 'Maven' | 'Go' | 'PyPI'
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

export interface Channel {
  id: string
  type: 'Slack' | 'Discord'
  name: string
}

export interface AlertRule {
  scope: 'Organização' | 'Grupo' | 'Projeto'
  target: string
  channel: string
  when: string
  mode: 'Imediato' | 'Resumo diário'
}

export interface Source {
  name: string
  role: string
  sync: string
  info: string
}

export interface LeakedSecret {
  project: string
  rule: string
  file: string
  masked: string
  commit: string
  active: 'Ativa' | 'Não verificada'
  seen: string
}
