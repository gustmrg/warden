import { and, eq, isNull, or } from 'drizzle-orm'
import type { db } from '../../db/index.js'
import { alertDelivery, alertRule, notificationChannel, type ChannelType } from '../../db/schema.js'
import { env } from '../../env.js'
import { decryptSecret } from '../encryption.js'
import { SEVERITY_RANK } from '../priority.js'
import { discordProvider } from './discord.js'
import type { AlertFinding, AlertMessage, AlertProvider, SeverityCounts } from './types.js'

// Novas plataformas: adicionar o valor em `channelTypeEnum` e o provider aqui (o tipo obriga).
export const providers: Record<ChannelType, AlertProvider> = {
  discord: discordProvider,
}

type Rule = typeof alertRule.$inferSelect
type Channel = typeof notificationChannel.$inferSelect

export interface ProjectAlertInput {
  project: { id: string; organizationId: string; name: string }
  isOnboarding: boolean
  counts: SeverityCounts
  newFindings: Array<Omit<AlertFinding, 'url'>>
}

const webUrl = (path: string) => (env.PUBLIC_WEB_URL ? new URL(path, env.PUBLIC_WEB_URL).toString() : null)

/** Regras do projeto sobrescrevem as da organização: se o projeto tiver ao menos uma, as da org são ignoradas. */
type Transaction = Parameters<Parameters<typeof db.transaction>[0]>[0]

async function resolveRules(tx: Transaction, organizationId: string, projectId: string) {
  const rows = await tx
    .select({ rule: alertRule, channel: notificationChannel })
    .from(alertRule)
    .innerJoin(notificationChannel, eq(notificationChannel.id, alertRule.channelId))
    .where(
      and(
        eq(alertRule.organizationId, organizationId),
        or(eq(alertRule.projectId, projectId), isNull(alertRule.projectId)),
      ),
    )

  const projectRules = rows.filter((r) => r.rule.projectId === projectId)
  return projectRules.length > 0 ? projectRules : rows
}

function ruleMatches(rule: Rule, f: Omit<AlertFinding, 'url'>): boolean {
  if (f.isDev && !rule.includeDev) return false
  if (f.inKev && rule.includeKev) return true
  return SEVERITY_RANK[f.severity] >= SEVERITY_RANK[rule.minSeverity]
}

function buildMessage(input: ProjectAlertInput, rules: Rule[]): AlertMessage | null {
  const project = { name: input.project.name, url: webUrl(`/projects/${input.project.id}`) }

  // No onboarding manda só o resumo, sem disparar o passivo histórico item a item
  if (input.isOnboarding) {
    return rules.some((r) => r.notifyOnboarding) ? { kind: 'onboarding', project, counts: input.counts } : null
  }

  const findings = input.newFindings
    .filter((f) => rules.some((r) => ruleMatches(r, f)))
    .sort((a, b) => Number(b.inKev) - Number(a.inKev) || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
    .map((f) => ({ ...f, url: webUrl(`/vulnerabilities/${f.findingId}`) }))

  return findings.length > 0 ? { kind: 'new_findings', project, findings } : null
}

export function sendToChannel(channel: Channel, message: AlertMessage) {
  return providers[channel.type].send(decryptSecret(channel.webhookUrlEncrypted), message)
}

export async function enqueueProjectAlerts(tx: Transaction, input: ProjectAlertInput): Promise<void> {
  const rows = await resolveRules(tx, input.project.organizationId, input.project.id)

  // Várias regras podem apontar para o mesmo canal: uma mensagem por canal, com a união dos filtros
  const byChannel = new Map<string, { channel: Channel; rules: Rule[] }>()
  for (const { rule, channel } of rows) {
    const entry = byChannel.get(channel.id) ?? { channel, rules: [] }
    entry.rules.push(rule)
    byChannel.set(channel.id, entry)
  }

  const deliveries = []
  for (const { channel, rules } of byChannel.values()) {
    const message = buildMessage(input, rules)
    if (message) deliveries.push({ channelId: channel.id, projectId: input.project.id, message })
  }
  if (deliveries.length) await tx.insert(alertDelivery).values(deliveries)
}

export function sendTestMessage(channel: Channel): Promise<void> {
  return sendToChannel(channel, { kind: 'test', channelName: channel.name })
}
