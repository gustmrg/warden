import type { AlertMessage } from '../services/alerts/types.js'
import {
  boolean,
  index,
  integer,
  jsonb,
  pgEnum,
  pgTable,
  primaryKey,
  real,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core'

export const collectionModeEnum = pgEnum('collection_mode', ['push', 'pull'])
export const severityEnum = pgEnum('severity', ['critical', 'high', 'medium', 'low', 'unknown'])
export const findingStatusEnum = pgEnum('finding_status', [
  'open',
  'resolved',
  'accepted',
  'not_applicable',
  'withdrawn',
])

export type SlaPolicy = {
  kev: number
  critical: number
  high: number
  medium: number
  low: number | null
}

export const DEFAULT_SLA_POLICY: SlaPolicy = {
  kev: 7,
  critical: 15,
  high: 30,
  medium: 90,
  low: null,
}

// --- Tenancy e projetos ---

export const organization = pgTable('organization', {
  id: uuid('id').defaultRandom().primaryKey(),
  name: text('name').notNull(),
  defaultSlaDaysJson: jsonb('default_sla_days_json').$type<SlaPolicy>().notNull().default(DEFAULT_SLA_POLICY),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
})

export const clientGroup = pgTable(
  'client_group',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organization.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    slaDaysOverrideJson: jsonb('sla_days_override_json').$type<Partial<SlaPolicy>>(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('client_group_org_idx').on(t.organizationId)],
)

export const project = pgTable(
  'project',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organization.id, { onDelete: 'cascade' }),
    groupId: uuid('group_id')
      .notNull()
      .references(() => clientGroup.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    collectionMode: collectionModeEnum('collection_mode').notNull().default('push'),
    scanIntervalHours: integer('scan_interval_hours').notNull().default(12),
    staleAfterDays: integer('stale_after_days').default(14),
    privatePackagePatterns: jsonb('private_package_patterns').$type<string[]>().notNull().default([]),
    repoRef: text('repo_ref'),
    lastEvaluatedAt: timestamp('last_evaluated_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('project_org_idx').on(t.organizationId),
    index('project_group_idx').on(t.groupId),
  ],
)

export const ingestToken = pgTable(
  'ingest_token',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    projectId: uuid('project_id')
      .notNull()
      .references(() => project.id, { onDelete: 'cascade' }),
    name: text('name').notNull().default('default'),
    tokenPrefix: text('token_prefix').notNull(),
    tokenHash: text('token_hash').notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('ingest_token_hash_idx').on(t.tokenHash),
    index('ingest_token_project_idx').on(t.projectId),
  ],
)

// --- Inventário ---

export const snapshot = pgTable(
  'snapshot',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organization.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => project.id, { onDelete: 'cascade' }),
    commitSha: text('commit_sha').notNull(),
    contentHash: text('content_hash').notNull(),
    source: text('source').notNull().default('cyclonedx'),
    receivedAt: timestamp('received_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('snapshot_project_received_idx').on(t.projectId, t.receivedAt),
    index('snapshot_org_idx').on(t.organizationId),
  ],
)

export const packageVersion = pgTable(
  'package_version',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    purl: text('purl').notNull(),
    ecosystem: text('ecosystem').notNull(),
    name: text('name').notNull(),
    version: text('version').notNull(),
  },
  (t) => [
    uniqueIndex('package_version_purl_idx').on(t.purl),
    index('package_version_eco_name_idx').on(t.ecosystem, t.name),
  ],
)

export const snapshotComponent = pgTable(
  'snapshot_component',
  {
    snapshotId: uuid('snapshot_id')
      .notNull()
      .references(() => snapshot.id, { onDelete: 'cascade' }),
    packageVersionId: uuid('package_version_id')
      .notNull()
      .references(() => packageVersion.id, { onDelete: 'cascade' }),
    isDirect: boolean('is_direct').notNull().default(false),
    isDev: boolean('is_dev').notNull().default(false),
    manifestPath: text('manifest_path').notNull().default(''),
    introducedBy: text('introduced_by'),
  },
  (t) => [
    primaryKey({ columns: [t.snapshotId, t.packageVersionId, t.manifestPath] }),
    index('snapshot_component_pkg_idx').on(t.packageVersionId),
  ],
)

// --- Vulnerabilidades (globais, sem tenant) ---

export const advisory = pgTable(
  'advisory',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    canonicalId: text('canonical_id').notNull(),
    aliases: jsonb('aliases').$type<string[]>().notNull().default([]),
    title: text('title').notNull().default(''),
    summary: text('summary').notNull().default(''),
    severity: severityEnum('severity').notNull().default('unknown'),
    cvssVector: text('cvss_vector'),
    cvssScore: real('cvss_score'),
    epss: real('epss'),
    inKev: boolean('in_kev').notNull().default(false),
    publishedAt: timestamp('published_at', { withTimezone: true }),
    modifiedAt: timestamp('modified_at', { withTimezone: true }).notNull(),
    withdrawnAt: timestamp('withdrawn_at', { withTimezone: true }),
    source: text('source').notNull().default('osv'),
    sourceUrl: text('source_url'),
    license: text('license'),
    raw: jsonb('raw').$type<Record<string, unknown>>(),
  },
  (t) => [uniqueIndex('advisory_canonical_id_idx').on(t.canonicalId)],
)

export const packageAdvisory = pgTable(
  'package_advisory',
  {
    packageVersionId: uuid('package_version_id')
      .notNull()
      .references(() => packageVersion.id, { onDelete: 'cascade' }),
    advisoryId: uuid('advisory_id')
      .notNull()
      .references(() => advisory.id, { onDelete: 'cascade' }),
    fixedVersion: text('fixed_version'),
  },
  (t) => [
    primaryKey({ columns: [t.packageVersionId, t.advisoryId] }),
    index('package_advisory_adv_idx').on(t.advisoryId),
  ],
)

// --- Achados por projeto e auditoria ---

export const finding = pgTable(
  'finding',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organization.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => project.id, { onDelete: 'cascade' }),
    packageKey: text('package_key').notNull(), // `${ecosystem}:${name}`
    packageVersionId: uuid('package_version_id')
      .notNull()
      .references(() => packageVersion.id, { onDelete: 'restrict' }),
    canonicalAdvisoryId: text('canonical_advisory_id').notNull(),
    advisoryId: uuid('advisory_id')
      .notNull()
      .references(() => advisory.id, { onDelete: 'restrict' }),
    status: findingStatusEnum('status').notNull().default('open'),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    resolvedAt: timestamp('resolved_at', { withTimezone: true }),
    dueAt: timestamp('due_at', { withTimezone: true }),
    acceptedExpiresAt: timestamp('accepted_expires_at', { withTimezone: true }),
    decidedBy: text('decided_by'),
    justification: text('justification'),
    externalIssueUrl: text('external_issue_url'),
  },
  (t) => [
    uniqueIndex('finding_unique_idx').on(t.projectId, t.packageKey, t.canonicalAdvisoryId),
    index('finding_org_status_idx').on(t.organizationId, t.status),
    index('finding_project_status_idx').on(t.projectId, t.status),
  ],
)

export const findingEvent = pgTable(
  'finding_event',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organization.id, { onDelete: 'cascade' }),
    findingId: uuid('finding_id')
      .notNull()
      .references(() => finding.id, { onDelete: 'cascade' }),
    eventType: text('event_type').notNull(),
    fromStatus: findingStatusEnum('from_status'),
    toStatus: findingStatusEnum('to_status'),
    note: text('note'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('finding_event_finding_idx').on(t.findingId, t.createdAt)],
)

// --- Alertas ---

export const channelTypeEnum = pgEnum('channel_type', ['discord'])
export type ChannelType = (typeof channelTypeEnum.enumValues)[number]

export const notificationChannel = pgTable(
  'notification_channel',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organization.id, { onDelete: 'cascade' }),
    type: channelTypeEnum('type').notNull(),
    name: text('name').notNull(),
    webhookUrlEncrypted: text('webhook_url_encrypted').notNull(),
    // Parte não secreta do destino, exibida no painel sem precisar descriptografar
    targetHint: text('target_hint').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('notification_channel_org_idx').on(t.organizationId)],
)

export const alertRule = pgTable(
  'alert_rule',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    organizationId: uuid('organization_id')
      .notNull()
      .references(() => organization.id, { onDelete: 'cascade' }),
    // null = padrão da organização; regras do projeto sobrescrevem as da organização
    projectId: uuid('project_id').references(() => project.id, { onDelete: 'cascade' }),
    channelId: uuid('channel_id')
      .notNull()
      .references(() => notificationChannel.id, { onDelete: 'restrict' }),
    minSeverity: severityEnum('min_severity').notNull().default('critical'),
    includeKev: boolean('include_kev').notNull().default(true),
    includeDev: boolean('include_dev').notNull().default(false),
    notifyOnboarding: boolean('notify_onboarding').notNull().default(true),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('alert_rule_org_idx').on(t.organizationId),
    index('alert_rule_project_idx').on(t.projectId),
  ],
)

export const sourceSync = pgTable('source_sync', {
  source: text('source').primaryKey(),
  lastSyncedAt: timestamp('last_synced_at', { withTimezone: true }).notNull(),
  cursor: text('cursor'),
})

export const alertDelivery = pgTable(
  'alert_delivery',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    channelId: uuid('channel_id').notNull().references(() => notificationChannel.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id').notNull().references(() => project.id, { onDelete: 'cascade' }),
    message: jsonb('message').$type<AlertMessage>().notNull(),
    attempts: integer('attempts').notNull().default(0),
    // NULL marks a permanent provider rejection.
    nextAttemptAt: timestamp('next_attempt_at', { withTimezone: true }).defaultNow(),
  },
  (t) => [index('alert_delivery_due_idx').on(t.nextAttemptAt)],
)
