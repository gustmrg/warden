import { z } from 'zod'
import type { AlertRule, ChannelType, RuleSeverity } from '@/types/domain'

export type RuleDraft = Omit<AlertRule, 'id' | 'createdAt'>

export const DEFAULT_RULE: Omit<RuleDraft, 'channelId' | 'projectId'> = {
  minSeverity: 'critical',
  includeKev: true,
  includeDev: false,
  notifyOnboarding: true,
}

export const CHANNEL_PLATFORMS: Record<ChannelType, { label: string; placeholder: string; webhookSteps: string[] }> = {
  discord: {
    label: 'Discord',
    placeholder: 'https://discord.com/api/webhooks/…',
    webhookSteps: [
      'In Discord, open the channel settings (gear icon next to the channel name).',
      'Go to Integrations → Webhooks → New Webhook.',
      'Name it (e.g. "Warden"), then click Copy Webhook URL.',
    ],
  },
}

export const channelNameSchema = z
  .string()
  .trim()
  .transform((v) => v.replace(/^#/, ''))
  .pipe(z.string().min(1, 'Enter the channel name.').max(80, 'Maximum is 80 characters.'))

export const SEVERITY_OPTIONS: [RuleSeverity, string][] = [
  ['critical', 'Critical'],
  ['high', 'High+'],
  ['medium', 'Medium+'],
  ['low', 'All'],
]

export const severityLabel = (s: RuleSeverity) => SEVERITY_OPTIONS.find(([v]) => v === s)![1]

/** Frase em linguagem natural do que a regra envia, mostrada enquanto o usuário configura. */
export function describeRuleSentence(rule: Omit<RuleDraft, 'channelId' | 'projectId'>): string {
  const severity =
    rule.minSeverity === 'low'
      ? 'every new vulnerability'
      : rule.minSeverity === 'critical'
        ? 'new Critical vulnerabilities'
        : `new ${rule.minSeverity === 'high' ? 'High' : 'Medium'} or Critical vulnerabilities`
  const deps = rule.includeDev ? 'production and dev dependencies' : 'production dependencies'
  const kev = rule.includeKev && rule.minSeverity !== 'low' ? ', plus anything in CISA KEV regardless of severity' : ''
  const onboarding = rule.notifyOnboarding
    ? ' On a project’s first inventory, a single summary instead.'
    : ' Nothing is sent for a project’s first inventory.'
  return `Alerts for ${severity} in ${deps}${kev}.${onboarding}`
}
