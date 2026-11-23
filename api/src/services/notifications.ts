import { env } from '../env.js'

export interface NotificationSummary {
  projectName: string
  isOnboarding: boolean
  counts: { critical: number; high: number; medium: number; low: number; kev: number }
  newCriticalOrKev: Array<{
    canonicalId: string
    packageName: string
    version: string
    fixedVersion: string | null
    inKev: boolean
    severity: string
  }>
}

/**
 * Envia notificação simples (Slack ou Discord incoming webhook) quando ALERT_WEBHOOK_URL estiver configurada.
 * No onboarding envia um único resumo; em execuções seguintes avisa apenas críticas em produção ou KEV novas.
 */
export async function sendPilotWebhook(summary: NotificationSummary): Promise<void> {
  if (!env.ALERT_WEBHOOK_URL) return

  let text: string | null = null

  if (summary.isOnboarding) {
    const { critical, high, medium, low, kev } = summary.counts
    text = [
      `**Warden — Projeto conectado: ${summary.projectName}**`,
      `Resumo inicial: ${kev} em CISA KEV · ${critical} críticas · ${high} altas · ${medium} médias · ${low} baixas.`,
    ].join('\n')
  } else if (summary.newCriticalOrKev.length > 0) {
    const lines = summary.newCriticalOrKev.slice(0, 10).map((item) => {
      const tag = item.inKev ? 'KEV' : item.severity.toUpperCase()
      const fix = item.fixedVersion ? `→ corrigir para \`${item.fixedVersion}\`` : '(sem correção listada)'
      return `- [${tag}] **${item.canonicalId}** em \`${item.packageName}@${item.version}\` ${fix}`
    })
    text = [`**Warden — Novos alertas prioritários em ${summary.projectName}**`, ...lines].join('\n')
  }

  if (!text) return

  const payload = env.ALERT_WEBHOOK_TYPE === 'slack' ? { text } : { content: text }

  const res = await fetch(env.ALERT_WEBHOOK_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  })

  if (!res.ok) {
    throw new Error(`Falha ao enviar webhook (${res.status})`)
  }
}
