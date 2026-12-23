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
  /** Primary ecosystem (most components), or '—' when the latest inventory has none. */
  eco: Ecosystem
  /** All ecosystems in the latest inventory, ordered by component count. */
  ecosystems?: Ecosystem[]
  provider: Provider
  mode: CollectMode
  interval: 6 | 12 | 24
  owner: string
  inventory: string
  commit: string
  privatePatterns: string
  staleDays: number
  repoRef?: string | null
  gitCredentialId?: string | null
  remediationGitCredentialId?: string | null
  defaultAgentProfileId?: string | null
  defaultBaseBranch?: string | null
  branchPrefix?: string
  openPrAsDraft?: boolean
  remediationTimeoutSeconds?: number | null
  lastEvaluatedAt?: string | null
  lastPullError?: string | null
  lastPullAttemptAt?: string | null
  componentsCount?: number
}

export type GitAccessScope = 'read' | 'read_write'

export type GitCredentialKind = 'token' | 'github_app'

export interface GitCredential {
  id: string
  provider: 'github'
  kind: GitCredentialKind
  name: string
  accessScope: GitAccessScope
  tokenHint: string
  githubAppId?: number
  githubInstallationId?: number
  githubBotLogin?: string
  projectCount: number
  createdAt: string
  updatedAt: string
}

export type AgentPreset = 'claude' | 'codex' | 'opencode' | 'gemini' | 'pi' | 'custom'

export interface AgentProfile {
  id: string
  name: string
  preset: AgentPreset
  binary: string
  model: string | null
  extraArgs: string[]
  timeoutSeconds: number
  isDefault: boolean
  enabled: boolean
  projectCount: number
  createdAt: string
  updatedAt: string
}

export type IntegrationProvider = 'jira' | 'linear' | 'gitlab'
export type IntegrationAuthKind = 'api_key' | 'basic_token' | 'oauth2'
export type IntegrationStatus = 'active' | 'error' | 'revoked'

export interface IntegrationConnection {
  id: string
  provider: IntegrationProvider
  authKind: IntegrationAuthKind
  name: string
  baseUrl: string
  tokenHint: string
  config: Record<string, unknown>
  writeEnabled: boolean
  status: IntegrationStatus
  lastTestedAt?: string | null
  lastSyncedAt?: string | null
  lastError?: string | null
  revokedAt?: string | null
  createdAt: string
  updatedAt: string
}

export interface IntegrationTestResult {
  ok: boolean
  identity?: string
  error?: string
  connection: IntegrationConnection
}

export type ExternalIssueStatusCategory = 'backlog' | 'todo' | 'in_progress' | 'done' | 'canceled' | 'unknown'

export interface TrackerContainer {
  id: string
  key: string
  name: string
  kind: 'project' | 'team'
  parentKey?: string
}

export interface TrackerRemoteLink {
  title?: string
  url: string
}

export interface ExternalIssue {
  connectionId: string
  provider: IntegrationProvider
  externalId: string
  key: string
  url: string
  title: string
  statusName: string
  statusCategory: ExternalIssueStatusCategory
  assigneeName?: string
  assigneeEmail?: string
  containerKey?: string
  containerName?: string
  parentKey?: string
  /** null when the links were not fetched, as in search results. */
  remoteLinks: TrackerRemoteLink[] | null
  remoteUpdatedAt?: string
}

export type RemediationScopeType = 'finding' | 'package' | 'project'
export type RemediationStatus =
  | 'queued'
  | 'cloning'
  | 'running'
  | 'verifying'
  | 'opening_pr'
  | 'succeeded'
  | 'no_changes'
  | 'failed'
  | 'cancelled'

export interface RemediationRunUsage {
  inputTokens?: number
  outputTokens?: number
  cacheReadTokens?: number
  cacheWriteTokens?: number
  totalTokens?: number
  costUsd?: number
}

export interface RemediationRunReportPackage {
  name: string
  from: string
  to: string
  status: string
  note?: string
}

export interface RemediationRunReportFile {
  path: string
  added?: number
  deleted?: number
  binary?: boolean
  summary?: string
}

export interface RemediationRunReportCheck {
  command: string
  result: string
  details?: string
}

export interface RemediationRunReport {
  summary?: string
  approach?: string
  packages?: RemediationRunReportPackage[]
  files?: RemediationRunReportFile[]
  checks?: RemediationRunReportCheck[]
  followUps?: string[]
  trivyNote?: string
}

export interface RemediationRunFinding {
  id: string
  advisoryId: string
  title: string
  severity: Severity
  inKev: boolean
  status: FindingStatus
  ecosystem: string
  packageName: string
  packageVersion: string
  fixedVersion: string | null
}

export interface RemediationRun {
  id: string
  projectId: string
  projectName: string
  agentProfileId: string | null
  agentProfileName: string | null
  agentModel: string | null
  agentPreset?: AgentPreset | null
  agentCliBinary?: string | null
  triggeredByUserId: string | null
  triggeredByName: string | null
  scopeType: RemediationScopeType
  packageKey: string
  status: RemediationStatus
  baseBranch: string
  branchName: string
  openAsDraft: boolean
  workspacePath: string | null
  commitSha: string | null
  prUrl: string | null
  prNumber: number | null
  summary: string | null
  errorMessage: string | null
  promptSnapshot?: string
  logTail?: string | null
  logTruncated?: boolean
  usage?: RemediationRunUsage | null
  report?: RemediationRunReport | null
  findingIds: string[]
  findings?: RemediationRunFinding[]
  startedAt: string | null
  finishedAt: string | null
  createdAt: string
  updatedAt: string
}

export interface RemediationLogChunk {
  seq: number
  content: string
  createdAt: string
}

export interface RemediationRunLogs {
  chunks: RemediationLogChunk[]
  nextSeq: number
  legacyLogTail?: string
}

export type RoleAssignment =
  | { assignmentId?: string; role: Role; scope: 'org' }
  | { assignmentId?: string; role: Role; scope: 'group' | 'project'; id: string }

export interface User {
  id: string
  initials: string
  name: string
  email: string
  avatarUrl?: string | null
  lastLoginAt?: string | null
  roles: RoleAssignment[]
}

export interface ProjectMember {
  userId: string
  name: string
  email: string
  avatarUrl?: string | null
  initials: string
  role: Role
  scopeType: 'organization' | 'group' | 'project'
  roleId: string
}

export interface UserAPIToken {
  id: string
  name: string
  tokenPrefix: string
  scopes: ('read' | 'write')[]
  expiresAt: string | null
  revokedAt: string | null
  lastUsedAt: string | null
  createdAt: string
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

export interface ReportMetrics {
  projects: number
  openProduction: number
  kev: number
  critical: number
  high: number
  medium: number
  low: number
  slaTracked: number
  slaOverdue: number
  withinSlaPct: number
  mttrDays: number | null
  resolvedInWindow: number
  acceptedRisks: number
  acceptedExpiringSoon: number
  acceptedExpired: number
}

export interface ReportClient extends ReportMetrics {
  id: string
  name: string
}

export interface ReportAcceptedRisk {
  findingId: string
  clientId: string
  clientName: string
  projectId: string
  projectName: string
  package: string
  version: string
  advisoryId: string
  severity: Severity
  inKev: boolean
  justification: string
  decidedBy: string
  expiresAt: string | null
}

export interface ReportTrendWeek {
  weekStart: string
  opened: number
  resolved: number
}

export interface ReportSummary {
  generatedAt: string
  scope: string
  mttrWindowDays: number
  expiringSoonDays: number
  totals: ReportMetrics
  clients: ReportClient[]
  acceptedRisks: ReportAcceptedRisk[]
  trend: ReportTrendWeek[]
}

export type SecurityScanSource = 'sarif' | 'http_tls' | 'zap_baseline' | 'zap_api'
export type SecurityScanStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled'
export type SecurityFindingCategory = 'dast' | 'sast' | 'secret' | 'misconfig' | 'posture'
export type TargetEnvironment = 'staging' | 'production'
export type TargetScanProfile = 'http_tls' | 'zap_baseline' | 'zap_api'
export type TargetVerificationMethod = 'dns_txt' | 'well_known'

export interface ProjectTarget {
  id: string
  organizationId: string
  projectId: string
  name: string
  url: string
  environment: TargetEnvironment
  scanProfile: TargetScanProfile
  enabled: boolean
  scheduleEnabled: boolean
  openapiUrl: string | null
  authConfigHint: string | null
  hasAuthConfig: boolean
  verificationToken: string
  verificationRecord: string
  verificationMethod: TargetVerificationMethod | null
  verifiedAt: string | null
  lastScannedAt: string | null
  createdAt: string
  updatedAt: string
}

export interface SecurityScanRun {
  id: string
  organizationId: string
  projectId: string
  projectName: string
  targetId: string | null
  targetName: string | null
  targetUrl: string | null
  triggeredByUserId: string | null
  source: SecurityScanSource
  toolName: string
  toolVersion: string
  status: SecurityScanStatus
  commitSha: string | null
  summary: string | null
  errorMessage: string | null
  logTail?: string | null
  findingsTotal: number
  findingsNew: number
  findingsResolved: number
  startedAt: string | null
  finishedAt: string | null
  createdAt: string
  updatedAt: string
}

export interface SecurityFindingEvent {
  id: string
  actorUserId: string | null
  eventType: string
  fromStatus: FindingStatus | null
  toStatus: FindingStatus | null
  note: string | null
  createdAt: string
}

export interface SecurityFinding {
  id: string
  organizationId: string
  projectId: string
  projectName?: string
  targetId: string | null
  targetName?: string | null
  targetUrl?: string | null
  lastScanRunId: string | null
  source: SecurityScanSource
  toolName: string
  category: SecurityFindingCategory
  fingerprint: string
  ruleId: string
  title: string
  description: string
  severity: Severity
  cweId: string | null
  owaspCategory: string | null
  location: string
  method: string | null
  evidenceRedacted: string | null
  remediation: string | null
  status: FindingStatus
  firstSeenAt: string
  lastSeenAt: string
  resolvedAt: string | null
  acceptedExpiresAt: string | null
  decidedBy: string | null
  justification: string | null
  externalIssueUrl: string | null
  events?: SecurityFindingEvent[]
}

export type ActivityType =
  | 'opened'
  | 'reopened'
  | 'acceptance_expired'
  | 'kev_added'
  | 'epss_increased'
  | 'fix_available'
  | 'resolved'

export interface ActivityEvent {
  id: string
  type: ActivityType
  note: string | null
  details: { from?: number | null; to?: number; fixedVersion?: string } | null
  createdAt: string
  finding: {
    id: string
    status: FindingStatus
    canonicalId: string
    title: string
    severity: Severity
    inKev: boolean
    epss: number | null
    packageName: string
    packageVersion: string
    fixedVersion: string | null
  }
  project: { id: string; name: string }
}

export interface ActivityPage {
  events: ActivityEvent[]
  nextCursor: string | null
  seenAt: string | null
  unseenCount: number
}
