import type {
  ActivityEvent,
  ActivityPage,
  ActivityType,
  Advisory,
  AgentPreset,
  AgentProfile,
  AlertChannel,
  AlertRule,
  ChannelType,
  ExternalIssue,
  Finding,
  FindingStatus,
  GitAccessScope,
  GitCredential,
  Group,
  IntegrationConnection,
  IntegrationProvider,
  IntegrationTestResult,
  Project,
  ProjectDependency,
  ProjectMember,
  ProjectTarget,
  ProjectToken,
  RemediationRun,
  RemediationRunLogs,
  RemediationScopeType,
  RemediationStatus,
  ReportSummary,
  Role,
  RoleAssignment,
  SecurityFinding,
  SecurityFindingCategory,
  SecurityFindingEvent,
  SecurityScanRun,
  SecurityScanSource,
  SecurityScanStatus,
  Severity,
  Source,
  TargetEnvironment,
  TargetScanProfile,
  TargetVerificationMethod,
  TrackerContainer,
  User,
  UserAPIToken,
} from '@/types/domain'
import { formatDateTime } from '@/lib/dates'

const API_BASE = ''

let unauthorizedHandler: (() => void) | null = null

/** Called when an authenticated request gets a 401, so the app can send the user back to sign in. */
export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    credentials: 'include',
    ...init,
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...init?.headers,
    },
  })
  if (!res.ok) throw await apiError(res)
  return (await res.json()) as T
}

async function apiError(res: Response): Promise<Error> {
  if (res.status === 401) unauthorizedHandler?.()
  const text = await res.text().catch(() => '')
  let detail = text || res.statusText
  try {
    const body = JSON.parse(text) as { error?: unknown }
    if (typeof body.error === 'string') detail = body.error
  } catch {
    // corpo não-JSON: mantém o texto bruto
  }
  return new Error(`API error (${res.status}): ${detail}`)
}

const groupLabel = (name: string | undefined) => (!name || name === 'Pessoal' ? 'Personal' : name)

// --- DTOs retornados pela API ---

interface ApiProject {
  id: string
  groupId: string
  groupName?: string
  name: string
  collectionMode: 'push' | 'pull'
  scanIntervalHours: number
  staleAfterDays: number | null
  privatePackagePatterns: string[]
  repoRef: string | null
  gitCredentialId: string | null
  remediationGitCredentialId: string | null
  defaultAgentProfileId: string | null
  defaultBaseBranch: string | null
  branchPrefix: string
  openPrAsDraft: boolean
  remediationTimeoutSeconds: number | null
  lastEvaluatedAt: string | null
  lastPullError?: string | null
  lastPullAttemptAt?: string | null
  ecosystems?: string[]
  componentsCount?: number
  latestSnapshot?: {
    id: string
    commitSha: string
    receivedAt: string
  } | null
}

interface ApiFinding {
  id: string
  projectId: string
  projectName: string
  status: 'open' | 'resolved' | 'accepted' | 'not_applicable' | 'withdrawn'
  firstSeenAt: string
  resolvedAt: string | null
  dueAt: string | null
  acceptedExpiresAt: string | null
  decidedBy: string | null
  justification: string | null
  externalIssueUrl: string | null
  events?: Array<{ date: string; text: string }>
  package: {
    purl: string
    ecosystem: string
    name: string
    version: string
    fixedVersion: string | null
  }
  component: {
    isDirect: boolean
    isDev: boolean
    manifestPath: string
    introducedBy: string | null
  }
  advisory: {
    canonicalId: string
    aliases: string[]
    title: string
    summary?: string
    severity: Severity
    cvssScore: number | null
    cvssVector: string | null
    epss: number | null
    inKev: boolean
    publishedAt?: string | null
    sourceUrl: string | null
  }
}

interface ApiSource {
  source: string
  lastSyncedAt: string
  cursor: string | null
}

function mapStatus(s: ApiFinding['status']): FindingStatus {
  if (s === 'not_applicable') return 'na'
  return s
}

function mapInterval(h: number): 6 | 12 | 24 {
  if (h === 6 || h === 12 || h === 24) return h
  return 12
}

export async function fetchDashboardData(): Promise<{
  groups: Group[]
  projects: Project[]
  findings: Finding[]
  advisories: Record<string, Advisory>
  sources: Source[]
}> {
  const [groupRes, projRes, findRes, srcRes] = await Promise.all([
    request<{ groups: Array<{ id: string; name: string }> }>('/api/v1/groups'),
    request<{ projects: ApiProject[] }>('/api/v1/projects'),
    request<{ findings: ApiFinding[] }>('/api/v1/findings?status=all'),
    request<{ sources: ApiSource[] }>('/api/v1/sources'),
  ])

  const groupMap = new Map<string, Group>()
  for (const g of groupRes.groups) {
    groupMap.set(g.id, {
      id: g.id,
      name: groupLabel(g.name),
      compliance: '',
    })
  }
  const projects: Project[] = projRes.projects.map((p) => {
    if (!groupMap.has(p.groupId)) {
      groupMap.set(p.groupId, {
        id: p.groupId,
        name: groupLabel(p.groupName),
        compliance: '',
      })
    }
    return {
      id: p.id,
      group: p.groupId,
      name: p.name,
      eco: p.ecosystems?.[0] ?? '—',
      ecosystems: p.ecosystems ?? [],
      provider: 'GitHub',
      mode: p.collectionMode,
      interval: mapInterval(p.scanIntervalHours),
      owner: 'ana',
      inventory: p.latestSnapshot?.receivedAt ?? '',
      commit: p.latestSnapshot?.commitSha ? p.latestSnapshot.commitSha.slice(0, 7) : '—',
      privatePatterns: (p.privatePackagePatterns ?? []).join(', '),
      staleDays: p.staleAfterDays ?? 14,
      repoRef: p.repoRef,
      gitCredentialId: p.gitCredentialId,
      remediationGitCredentialId: p.remediationGitCredentialId,
      defaultAgentProfileId: p.defaultAgentProfileId,
      defaultBaseBranch: p.defaultBaseBranch,
      branchPrefix: p.branchPrefix || 'warden/fix-',
      openPrAsDraft: p.openPrAsDraft ?? true,
      remediationTimeoutSeconds: p.remediationTimeoutSeconds ?? null,
      lastEvaluatedAt: p.lastEvaluatedAt,
      lastPullError: p.lastPullError ?? null,
      lastPullAttemptAt: p.lastPullAttemptAt ?? null,
      componentsCount: p.componentsCount ?? 0,
    }
  })

  const advisories: Record<string, Advisory> = {}
  const findings: Finding[] = findRes.findings.map((f) => {
    advisories[f.advisory.canonicalId] = {
      title: f.advisory.title || f.advisory.canonicalId,
      sev: f.advisory.severity,
      cvss: f.advisory.cvssScore,
      epss: f.advisory.epss ?? 0,
      kev: f.advisory.inKev,
      published: f.advisory.publishedAt ?? f.firstSeenAt,
      aliases: f.advisory.aliases.filter((a) => a !== f.advisory.canonicalId),
      text: f.advisory.summary || f.advisory.title || 'No detailed description provided by the source.',
      sourceUrl: f.advisory.sourceUrl,
    }

    return {
      id: f.id,
      project: f.projectId,
      adv: f.advisory.canonicalId,
      pkg: f.package.name,
      eco: f.package.ecosystem,
      ver: f.package.version,
      fix: f.package.fixedVersion ?? 'no fix',
      direct: f.component.isDirect,
      dev: f.component.isDev,
      via: f.component.introducedBy,
      manifest: f.component.manifestPath || 'CycloneDX SBOM',
      ticket: f.externalIssueUrl,
      status: mapStatus(f.status),
      seen: f.firstSeenAt,
      resolved: f.resolvedAt ?? undefined,
      by: f.decidedBy ?? undefined,
      expires: f.acceptedExpiresAt ?? undefined,
      why: f.justification ?? undefined,
      events: f.events ?? [],
    }
  })

  const syncByKey = new Map(srcRes.sources.map((s) => [s.source, s]))
  const sources: Source[] = [
    {
      name: 'OSV.dev',
      role: 'Primary vulnerability database across ecosystems (npm, NuGet, PyPI, Go, Maven, Cargo, etc.)',
      sync: syncByKey.has('osv') ? formatDateTime(syncByKey.get('osv')!.lastSyncedAt) : '',
      info: 'REST API (/v1/querybatch and /v1/vulns) · CC-BY-4.0 license',
      synced: syncByKey.has('osv'),
      trigger: "Queried for a project's packages every time a project with an inventory is evaluated.",
    },
    {
      name: 'CISA KEV',
      role: 'Known Exploited Vulnerabilities catalog (active exploitation signal)',
      sync: syncByKey.has('cisa_kev') ? formatDateTime(syncByKey.get('cisa_kev')!.lastSyncedAt) : '',
      info: syncByKey.get('cisa_kev')?.cursor ? `Catalog ${syncByKey.get('cisa_kev')!.cursor}` : 'Public JSON feed',
      synced: syncByKey.has('cisa_kev'),
      trigger: 'Full catalog downloaded on every re-evaluation, once at least one project exists.',
    },
    {
      name: 'EPSS (FIRST.org)',
      role: '30-day exploitation probability score (indexed by CVE)',
      sync: syncByKey.has('epss') ? formatDateTime(syncByKey.get('epss')!.lastSyncedAt) : '',
      info: 'api.first.org/data/v1/epss',
      synced: syncByKey.has('epss'),
      trigger: 'Queried for the CVEs found in an evaluation. Stays unused until a vulnerability with a CVE shows up.',
    },
    {
      name: 'NVD',
      role: 'CVSS fallback (by CVE) when OSV has no severity for an advisory',
      sync: syncByKey.has('nvd') ? formatDateTime(syncByKey.get('nvd')!.lastSyncedAt) : '',
      info: 'services.nvd.nist.gov/rest/json/cves/2.0',
      synced: syncByKey.has('nvd'),
      trigger: 'Optional fallback: only queried when OSV has no severity for an advisory. Never being used is normal.',
      fallback: true,
    },
  ]

  return {
    groups: Array.from(groupMap.values()),
    projects,
    findings,
    advisories,
    sources,
  }
}

export async function createProjectApi(input: {
  name: string
  repoRef?: string
  gitCredentialId?: string | null
  collectionMode?: 'push' | 'pull'
  scanIntervalHours?: 6 | 12 | 24
  staleAfterDays?: number
  privatePackagePatterns?: string[]
}) {
  return request<{
    project: ApiProject
    // null no modo pull: o Warden clona o repositório e não recebe uploads
    ingestToken: { id: string; name: string; tokenPrefix: string; token: string } | null
  }>('/api/v1/projects', {
    method: 'POST',
    body: JSON.stringify(input),
  })
}

export async function updateProjectApi(
  id: string,
  input: {
    collectionMode?: 'push' | 'pull'
    repoRef?: string | null
    gitCredentialId?: string | null
    remediationGitCredentialId?: string | null
    defaultAgentProfileId?: string | null
    defaultBaseBranch?: string | null
    branchPrefix?: string
    openPrAsDraft?: boolean
    remediationTimeoutSeconds?: number | null
    scanIntervalHours?: 6 | 12 | 24
    staleAfterDays?: number
    privatePackagePatterns?: string[]
  },
) {
  return request<{ project: ApiProject }>(`/api/v1/projects/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(input),
  })
}

export async function fetchProjectDetailApi(id: string) {
  return request<{
    project: ApiProject
    latestSnapshot: { id: string; commitSha: string; receivedAt: string } | null
    tokens: ProjectToken[]
  }>(`/api/v1/projects/${id}`)
}

export type CollectProjectResponse =
  | { deduplicated: true; commitSha: string; snapshotId: string }
  | {
      deduplicated: false
      commitSha: string
      snapshotId: string
      componentsCount: number
      evaluation: { findingsOpened: number; findingsResolved: number }
    }

export async function collectProjectApi(id: string) {
  return request<CollectProjectResponse>(`/api/v1/projects/${id}/collect`, { method: 'POST' })
}

export async function fetchProjectDependenciesApi(id: string) {
  return request<{
    commitSha: string | null
    receivedAt: string | null
    total: number
    dependencies: ProjectDependency[]
  }>(`/api/v1/projects/${id}/dependencies`)
}

export async function createProjectTokenApi(projectId: string, name = 'ci') {
  return request<{ id: string; name: string; tokenPrefix: string; token: string }>(
    `/api/v1/projects/${projectId}/tokens`,
    {
      method: 'POST',
      body: JSON.stringify({ name }),
    },
  )
}

export async function revokeProjectTokenApi(projectId: string, tokenId: string) {
  return request<{ revoked: boolean; id: string }>(`/api/v1/projects/${projectId}/tokens/${tokenId}`, {
    method: 'DELETE',
  })
}

export async function triageFindingApi(
  findingId: string,
  payload:
    | { status: 'accepted'; justification: string; acceptedExpiresAt: string; decidedBy: string }
    | { status: 'not_applicable'; justification: string; decidedBy: string }
    | { status: 'open'; note?: string },
) {
  return request<{ finding: unknown }>(`/api/v1/findings/${findingId}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
}

export async function linkFindingTicketApi(
  findingId: string,
  payload: { externalIssueUrl: string | null; decidedBy?: string },
) {
  return request<{ finding: unknown }>(`/api/v1/findings/${findingId}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
}

export async function triggerSyncApi() {
  return request<{ syncedProjects: number; results: unknown[] }>('/api/v1/sync', {
    method: 'POST',
  })
}

// --- Alertas ---

export async function fetchAlertChannelsApi() {
  const res = await request<{ channels: AlertChannel[] }>('/api/v1/alert-channels')
  return res.channels
}

export async function fetchAlertConfigApi() {
  const [channels, ruleRes] = await Promise.all([
    fetchAlertChannelsApi(),
    request<{ rules: AlertRule[] }>('/api/v1/alert-rules'),
  ])
  return { channels, rules: ruleRes.rules }
}

export async function createAlertChannelApi(input: { type: ChannelType; name: string; webhookUrl: string }) {
  return request<{ channel: AlertChannel }>('/api/v1/alert-channels', {
    method: 'POST',
    body: JSON.stringify(input),
  })
}

/** Omit `webhookUrl` to keep the current webhook; a new one is verified with the provider before saving. */
export async function updateAlertChannelApi(id: string, input: { name: string; webhookUrl?: string }) {
  return request<{ channel: AlertChannel }>(`/api/v1/alert-channels/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(input),
  })
}

export async function testAlertChannelApi(id: string) {
  return request<{ sent: boolean }>(`/api/v1/alert-channels/${id}/test`, { method: 'POST' })
}

export async function deleteAlertChannelApi(id: string) {
  return request<{ deleted: boolean }>(`/api/v1/alert-channels/${id}`, { method: 'DELETE' })
}

export async function createAlertRuleApi(input: Omit<AlertRule, 'id' | 'createdAt'>) {
  return request<{ rule: AlertRule }>('/api/v1/alert-rules', {
    method: 'POST',
    body: JSON.stringify(input),
  })
}

/** A rule's scope (`projectId`) cannot change after creation. */
export async function updateAlertRuleApi(
  id: string,
  input: Pick<AlertRule, 'channelId' | 'minSeverity' | 'includeKev' | 'includeDev' | 'notifyOnboarding'>,
) {
  return request<{ rule: AlertRule }>(`/api/v1/alert-rules/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(input),
  })
}

export async function deleteAlertRuleApi(id: string) {
  return request<{ deleted: boolean }>(`/api/v1/alert-rules/${id}`, { method: 'DELETE' })
}

// --- Auth, Members & Personal API Tokens ---

interface ApiRoleAssignment {
  id: string
  role: Role
  scopeType: 'organization' | 'group' | 'project'
  scopeId: string
}

interface ApiUser {
  id: string
  email: string
  name: string
  avatarUrl: string | null
  initials: string
  lastLoginAt: string | null
  createdAt: string
  roles: ApiRoleAssignment[]
}

function mapRoleAssignment(r: ApiRoleAssignment): RoleAssignment {
  if (r.scopeType === 'organization') {
    return { assignmentId: r.id, role: r.role, scope: 'org' }
  }
  return { assignmentId: r.id, role: r.role, scope: r.scopeType, id: r.scopeId }
}

function mapUser(u: ApiUser): User {
  return {
    id: u.id,
    initials: u.initials,
    name: u.name || u.email,
    email: u.email,
    avatarUrl: u.avatarUrl,
    lastLoginAt: u.lastLoginAt,
    roles: (u.roles ?? []).map(mapRoleAssignment),
  }
}

export async function fetchAuthProvidersApi() {
  return request<{ google: boolean; dev: boolean }>('/api/v1/auth/providers')
}

export async function devLoginApi(email: string) {
  await request<{ user: ApiUser }>('/api/v1/auth/dev/login', {
    method: 'POST',
    body: JSON.stringify({ email }),
  })
}

export async function fetchAuthMeApi(): Promise<User | null> {
  const res = await fetch(`${API_BASE}/api/v1/auth/me`, { credentials: 'include' })
  if (res.status === 401) return null
  if (!res.ok) {
    throw new Error(`API error (${res.status})`)
  }
  const data = (await res.json()) as { user: ApiUser }
  return mapUser(data.user)
}

export async function fetchVersionApi(): Promise<string> {
  const res = await request<{ version: string }>('/api/v1/version')
  return res.version
}

export async function logoutApi() {
  await request<{ ok: boolean }>('/api/v1/auth/logout', { method: 'POST' })
}

export async function fetchMembersApi(): Promise<User[]> {
  const res = await request<{ members: ApiUser[] }>('/api/v1/members')
  return res.members.map(mapUser)
}

export async function inviteMemberApi(input: {
  email: string
  name?: string
  role: Role
  scopeType: 'organization' | 'group' | 'project'
  scopeId?: string
}): Promise<User> {
  const res = await request<{ member: ApiUser }>('/api/v1/members', {
    method: 'POST',
    body: JSON.stringify(input),
  })
  return mapUser(res.member)
}

export async function deleteMemberApi(id: string) {
  return request<{ deleted: boolean }>(`/api/v1/members/${id}`, { method: 'DELETE' })
}

export async function upsertMemberRoleApi(
  userId: string,
  input: { role: Role; scopeType: 'organization' | 'group' | 'project'; scopeId?: string },
) {
  return request<{ role: ApiRoleAssignment }>(`/api/v1/members/${userId}/roles`, {
    method: 'POST',
    body: JSON.stringify(input),
  })
}

export async function deleteMemberRoleApi(userId: string, roleId: string) {
  return request<{ deleted: boolean }>(`/api/v1/members/${userId}/roles/${roleId}`, { method: 'DELETE' })
}

export async function fetchProjectMembersApi(projectId: string): Promise<ProjectMember[]> {
  const res = await request<{ members: ProjectMember[] }>(`/api/v1/projects/${projectId}/members`)
  return res.members
}

export async function addProjectMemberApi(projectId: string, input: { email: string; role: 'maintainer' | 'reader' }) {
  return request<{ role: ApiRoleAssignment }>(`/api/v1/projects/${projectId}/members`, {
    method: 'POST',
    body: JSON.stringify(input),
  })
}

export async function fetchMyTokensApi(): Promise<UserAPIToken[]> {
  const res = await request<{ tokens: UserAPIToken[] }>('/api/v1/me/tokens')
  return res.tokens
}

export async function createMyTokenApi(input: {
  name: string
  scopes: ('read' | 'write')[]
  expiresInDays?: number
}) {
  return request<{ token: string; record: UserAPIToken }>('/api/v1/me/tokens', {
    method: 'POST',
    body: JSON.stringify(input),
  })
}

export async function revokeMyTokenApi(id: string) {
  return request<{ revoked: boolean }>(`/api/v1/me/tokens/${id}`, { method: 'DELETE' })
}

// --- Git credentials ---

export async function fetchGitCredentialsApi() {
  return request<{
    credentials: GitCredential[]
    encryptionConfigured: boolean
    globalTokenConfigured: boolean
  }>('/api/v1/git-credentials')
}

export type CreateGitCredentialInput =
  | { kind: 'token'; name: string; accessScope: GitAccessScope; token: string }
  | { kind: 'github_app'; name: string; githubAppId: number; githubInstallationId: number; privateKey: string }

export async function createGitCredentialApi(input: CreateGitCredentialInput) {
  return request<{ credential: GitCredential }>('/api/v1/git-credentials', {
    method: 'POST',
    body: JSON.stringify(input),
  })
}

export async function updateGitCredentialApi(
  id: string,
  input: {
    name?: string
    accessScope?: GitAccessScope
    token?: string
    githubInstallationId?: number
    privateKey?: string
  },
) {
  return request<{ credential: GitCredential }>(`/api/v1/git-credentials/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(input),
  })
}

export async function deleteGitCredentialApi(id: string) {
  return request<{ deleted: boolean; id: string }>(`/api/v1/git-credentials/${id}`, {
    method: 'DELETE',
  })
}

// --- Coding agent profiles ---

export async function fetchAgentProfilesApi() {
  const res = await request<{ profiles: AgentProfile[] }>('/api/v1/agent-profiles')
  return res.profiles
}

export async function createAgentProfileApi(input: {
  name: string
  preset: AgentPreset
  binary?: string
  model?: string | null
  extraArgs?: string[]
  timeoutSeconds?: number
  isDefault?: boolean
  enabled?: boolean
}) {
  return request<{ profile: AgentProfile }>('/api/v1/agent-profiles', {
    method: 'POST',
    body: JSON.stringify(input),
  })
}

export async function updateAgentProfileApi(
  id: string,
  input: {
    name?: string
    preset?: AgentPreset
    binary?: string
    model?: string | null
    extraArgs?: string[]
    timeoutSeconds?: number
    isDefault?: boolean
    enabled?: boolean
  },
) {
  return request<{ profile: AgentProfile }>(`/api/v1/agent-profiles/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(input),
  })
}

export async function deleteAgentProfileApi(id: string) {
  return request<{ deleted: boolean; id: string }>(`/api/v1/agent-profiles/${id}`, {
    method: 'DELETE',
  })
}

// --- Automated remediation runs ---

export async function triggerRemediationApi(
  projectId: string,
  input: {
    scopeType: RemediationScopeType
    findingId?: string
    packageKey?: string
    agentProfileId?: string
    baseBranch?: string | null
    openAsDraft?: boolean
  },
) {
  return request<{ run: RemediationRun }>(`/api/v1/projects/${projectId}/remediations`, {
    method: 'POST',
    body: JSON.stringify(input),
  })
}

export async function fetchRemediationsApi(params?: {
  projectId?: string
  findingId?: string
  status?: RemediationStatus
  limit?: number
}): Promise<RemediationRun[]> {
  const query = new URLSearchParams()
  if (params?.projectId) query.set('projectId', params.projectId)
  if (params?.findingId) query.set('findingId', params.findingId)
  if (params?.status) query.set('status', params.status)
  if (params?.limit) query.set('limit', String(params.limit))
  const suffix = query.toString() ? `?${query.toString()}` : ''
  const res = await request<{ runs: RemediationRun[] }>(`/api/v1/remediations${suffix}`)
  return res.runs
}

export async function fetchRemediationDetailApi(runId: string): Promise<RemediationRun> {
  const res = await request<{
    run: Omit<RemediationRun, 'findings'> & {
      findings?: Array<Omit<NonNullable<RemediationRun['findings']>[number], 'status'> & { status: ApiFinding['status'] }>
    }
  }>(`/api/v1/remediations/${runId}`)
  return {
    ...res.run,
    findings: res.run.findings?.map((f) => ({ ...f, status: mapStatus(f.status) })),
  }
}

export async function fetchRemediationLogsApi(runId: string, afterSeq = 0): Promise<RemediationRunLogs> {
  const suffix = afterSeq > 0 ? `?afterSeq=${afterSeq}` : ''
  return request<RemediationRunLogs>(`/api/v1/remediations/${runId}/logs${suffix}`)
}

export async function cancelRemediationApi(runId: string): Promise<RemediationRun> {
  const res = await request<{ run: RemediationRun }>(`/api/v1/remediations/${runId}/cancel`, {
    method: 'POST',
  })
  return res.run
}

// --- Reports ---

export async function fetchReportSummaryApi(groupId?: string): Promise<ReportSummary> {
  const query = groupId ? `?groupId=${encodeURIComponent(groupId)}` : ''
  const report = await request<ReportSummary>(`/api/v1/reports/summary${query}`)
  return {
    ...report,
    scope: groupId ? groupLabel(report.scope) : report.scope,
    clients: report.clients.map((c) => ({ ...c, name: groupLabel(c.name) })),
    acceptedRisks: report.acceptedRisks.map((a) => ({ ...a, clientName: groupLabel(a.clientName) })),
  }
}

export async function downloadReportApi(format: 'csv' | 'pdf', groupId?: string): Promise<{ blob: Blob; filename: string }> {
  const params = new URLSearchParams({ format })
  if (groupId) params.set('groupId', groupId)
  const res = await fetch(`${API_BASE}/api/v1/reports/export?${params}`, { credentials: 'include' })
  if (!res.ok) throw await apiError(res)
  const filename = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? `warden-report.${format}`
  return { blob: await res.blob(), filename }
}

// --- Security targets, scan runs & security findings ---

type RawSecurityFinding = Omit<SecurityFinding, 'status' | 'events'> & {
  status: ApiFinding['status']
  events?: Array<
    Omit<SecurityFindingEvent, 'fromStatus' | 'toStatus'> & {
      fromStatus: ApiFinding['status'] | null
      toStatus: ApiFinding['status'] | null
    }
  >
}

function mapSecurityFinding(raw: RawSecurityFinding): SecurityFinding {
  return {
    ...raw,
    status: mapStatus(raw.status),
    events: raw.events?.map((ev) => ({
      ...ev,
      fromStatus: ev.fromStatus ? mapStatus(ev.fromStatus) : null,
      toStatus: ev.toStatus ? mapStatus(ev.toStatus) : null,
    })),
  }
}

export async function fetchProjectTargetsApi(projectId: string): Promise<ProjectTarget[]> {
  const res = await request<{ targets: ProjectTarget[] }>(`/api/v1/projects/${projectId}/targets`)
  return res.targets
}

export async function createProjectTargetApi(
  projectId: string,
  payload: {
    name: string
    url: string
    environment: TargetEnvironment
    scanProfile: TargetScanProfile
    enabled?: boolean
    scheduleEnabled?: boolean
    openapiUrl?: string | null
    authConfig?: { headerName: string; headerValue: string } | null
  },
): Promise<ProjectTarget> {
  const res = await request<{ target: ProjectTarget }>(`/api/v1/projects/${projectId}/targets`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
  return res.target
}

export async function updateProjectTargetApi(
  projectId: string,
  targetId: string,
  payload: {
    name?: string
    url?: string
    environment?: TargetEnvironment
    scanProfile?: TargetScanProfile
    enabled?: boolean
    scheduleEnabled?: boolean
    openapiUrl?: string | null
    authConfig?: { headerName: string; headerValue: string } | null
    clearAuthConfig?: boolean
  },
): Promise<ProjectTarget> {
  const res = await request<{ target: ProjectTarget }>(`/api/v1/projects/${projectId}/targets/${targetId}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
  return res.target
}

export async function deleteProjectTargetApi(projectId: string, targetId: string): Promise<void> {
  const res = await fetch(`${API_BASE}/api/v1/projects/${projectId}/targets/${targetId}`, {
    method: 'DELETE',
    credentials: 'include',
  })
  if (!res.ok) throw await apiError(res)
}

export async function verifyProjectTargetApi(
  projectId: string,
  targetId: string,
  method: TargetVerificationMethod,
): Promise<ProjectTarget> {
  const res = await request<{ target: ProjectTarget }>(`/api/v1/projects/${projectId}/targets/${targetId}/verify`, {
    method: 'POST',
    body: JSON.stringify({ method }),
  })
  return res.target
}

export async function scanProjectTargetApi(
  projectId: string,
  targetId: string,
  profile?: TargetScanProfile,
): Promise<{ scan: { runId?: string; id?: string; findingsTotal?: number; findingsNew?: number; findingsResolved?: number; status?: SecurityScanStatus } }> {
  return request(`/api/v1/projects/${projectId}/targets/${targetId}/scan`, {
    method: 'POST',
    body: JSON.stringify(profile ? { profile } : {}),
  })
}

export async function fetchSecurityScansApi(params?: {
  projectId?: string
  targetId?: string
  source?: SecurityScanSource
  status?: SecurityScanStatus
}): Promise<SecurityScanRun[]> {
  const q = new URLSearchParams()
  if (params?.projectId) q.set('projectId', params.projectId)
  if (params?.targetId) q.set('targetId', params.targetId)
  if (params?.source) q.set('source', params.source)
  if (params?.status) q.set('status', params.status)
  const suffix = q.toString() ? `?${q.toString()}` : ''
  const res = await request<{ scans: SecurityScanRun[] }>(`/api/v1/security-scans${suffix}`)
  return res.scans
}

export async function fetchSecurityFindingsApi(params?: {
  projectId?: string
  targetId?: string
  status?: 'open' | 'resolved' | 'accepted' | 'not_applicable' | 'all'
  severity?: Severity
  category?: SecurityFindingCategory
  source?: SecurityScanSource
  search?: string
}): Promise<SecurityFinding[]> {
  const q = new URLSearchParams()
  if (params?.projectId) q.set('projectId', params.projectId)
  if (params?.targetId) q.set('targetId', params.targetId)
  if (params?.status) q.set('status', params.status)
  if (params?.severity) q.set('severity', params.severity)
  if (params?.category) q.set('category', params.category)
  if (params?.source) q.set('source', params.source)
  if (params?.search) q.set('search', params.search)
  const suffix = q.toString() ? `?${q.toString()}` : ''
  const res = await request<{ findings: RawSecurityFinding[] }>(`/api/v1/security-findings${suffix}`)
  return res.findings.map(mapSecurityFinding)
}

export async function fetchSecurityFindingDetailApi(id: string): Promise<SecurityFinding> {
  const res = await request<{ finding: RawSecurityFinding }>(`/api/v1/security-findings/${id}`)
  return mapSecurityFinding(res.finding)
}

export async function triageSecurityFindingApi(
  id: string,
  payload:
    | { status: 'accepted'; justification: string; acceptedExpiresAt: string }
    | { status: 'not_applicable'; justification: string }
    | { status: 'open'; note?: string },
): Promise<SecurityFinding> {
  const res = await request<{ finding: RawSecurityFinding }>(`/api/v1/security-findings/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
  return mapSecurityFinding(res.finding)
}

export async function linkSecurityFindingTicketApi(id: string, externalIssueUrl: string | null): Promise<SecurityFinding> {
  const res = await request<{ finding: RawSecurityFinding }>(`/api/v1/security-findings/${id}`, {
    method: 'PATCH',
    body: JSON.stringify({ externalIssueUrl }),
  })
  return mapSecurityFinding(res.finding)
}

export async function cancelSecurityScanApi(scanId: string): Promise<SecurityScanRun> {
  const res = await request<{ scan: SecurityScanRun }>(`/api/v1/security-scans/${scanId}/cancel`, {
    method: 'POST',
  })
  return res.scan
}

// --- What's new (finding activity) ---

type ApiActivityEvent = Omit<ActivityEvent, 'finding'> & {
  finding: Omit<ActivityEvent['finding'], 'status'> & { status: ApiFinding['status'] }
}

export async function fetchActivityApi(params?: {
  types?: ActivityType[]
  projectId?: string
  cursor?: string
  limit?: number
}): Promise<ActivityPage> {
  const q = new URLSearchParams()
  if (params?.types?.length) q.set('type', params.types.join(','))
  if (params?.projectId) q.set('projectId', params.projectId)
  if (params?.cursor) q.set('cursor', params.cursor)
  if (params?.limit) q.set('limit', String(params.limit))
  const qs = q.toString()
  const res = await request<Omit<ActivityPage, 'events'> & { events: ApiActivityEvent[] }>(`/api/v1/activity${qs ? `?${qs}` : ''}`)
  return {
    ...res,
    events: res.events.map((ev) => ({ ...ev, finding: { ...ev.finding, status: mapStatus(ev.finding.status) } })),
  }
}

/** Marks activity as seen up to `until` (the newest event shown), so events that arrive meanwhile stay unseen. */
export async function markActivitySeenApi(until?: string): Promise<{ seenAt: string }> {
  return request('/api/v1/activity/seen', { method: 'POST', body: JSON.stringify(until ? { until } : {}) })
}

// --- Organization integration connections (Jira, Linear, GitLab) ---

export async function fetchIntegrationsApi(): Promise<{
  connections: IntegrationConnection[]
  encryptionConfigured: boolean
  allowedHosts: string[]
}> {
  return request('/api/v1/integrations')
}

export async function createIntegrationApi(input: {
  provider: IntegrationProvider
  name: string
  baseUrl?: string
  apiKey?: string
  email?: string
  apiToken?: string
}): Promise<IntegrationConnection> {
  const res = await request<{ connection: IntegrationConnection }>('/api/v1/integrations', {
    method: 'POST',
    body: JSON.stringify(input),
  })
  return res.connection
}

export async function updateIntegrationApi(
  id: string,
  input: {
    name?: string
    baseUrl?: string
    config?: { allowedContainers: string[]; extraFilter?: string }
    writeEnabled?: boolean
    apiKey?: string
    email?: string
    apiToken?: string
  },
): Promise<IntegrationConnection> {
  const res = await request<{ connection: IntegrationConnection }>(`/api/v1/integrations/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(input),
  })
  return res.connection
}

export async function testIntegrationApi(id: string): Promise<IntegrationTestResult> {
  return request<IntegrationTestResult>(`/api/v1/integrations/${id}/test`, { method: 'POST' })
}

export async function rotateIntegrationApi(
  id: string,
  input: { apiKey?: string; email?: string; apiToken?: string },
): Promise<IntegrationConnection> {
  const res = await request<{ connection: IntegrationConnection }>(`/api/v1/integrations/${id}/rotate`, {
    method: 'POST',
    body: JSON.stringify(input),
  })
  return res.connection
}

export async function revokeIntegrationApi(id: string): Promise<IntegrationConnection> {
  const res = await request<{ connection: IntegrationConnection }>(`/api/v1/integrations/${id}/revoke`, {
    method: 'POST',
  })
  return res.connection
}

export async function deleteIntegrationApi(id: string): Promise<void> {
  await request<{ deleted: boolean }>(`/api/v1/integrations/${id}`, { method: 'DELETE' })
}

export async function fetchIntegrationContainersApi(id: string): Promise<{
  containers: TrackerContainer[]
  allowedContainers: string[]
}> {
  return request(`/api/v1/integrations/${id}/containers`)
}

export async function searchIntegrationIssuesApi(
  id: string,
  params?: { q?: string; containers?: string[]; limit?: number },
): Promise<{ issues: ExternalIssue[]; allowedContainers: string[] }> {
  const q = new URLSearchParams()
  if (params?.q) q.set('q', params.q)
  if (params?.containers?.length) q.set('containers', params.containers.join(','))
  if (params?.limit) q.set('limit', String(params.limit))
  const qs = q.toString()
  return request(`/api/v1/integrations/${id}/issues${qs ? `?${qs}` : ''}`)
}

export async function lookupIntegrationIssueApi(id: string, ref: string): Promise<ExternalIssue> {
  const q = new URLSearchParams({ ref })
  const res = await request<{ issue: ExternalIssue }>(`/api/v1/integrations/${id}/issues/lookup?${q.toString()}`)
  return res.issue
}
