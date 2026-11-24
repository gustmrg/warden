import type { Severity } from '../sources/cvss.js'
import { AlertDeliveryError } from './types.js'
import type { AlertFinding, AlertMessage, AlertProvider } from './types.js'

const ALLOWED_HOSTS = new Set(['discord.com', 'discordapp.com', 'canary.discord.com', 'ptb.discord.com'])
const WEBHOOK_PATH = /^\/api(?:\/v\d+)?\/webhooks\/(\d+)\/([\w-]+)\/?$/

const MAX_LINES = 15
const MAX_DESCRIPTION = 4096
const MAX_RETRY_AFTER_SECONDS = 10
const REQUEST_TIMEOUT_MS = 10_000

const COLORS: Record<Severity | 'kev', number> = {
  kev: 0x7f1d1d,
  critical: 0xdc2626,
  high: 0xea580c,
  medium: 0xca8a04,
  low: 0x2563eb,
  unknown: 0x6b7280,
}

interface DiscordEmbed {
  title: string
  url?: string
  description: string
  color: number
  footer?: { text: string }
}

interface DiscordPayload {
  username: string
  content?: string
  embeds?: DiscordEmbed[]
  // Sem isso, um texto vindo de fonte externa (ex.: nome de projeto) poderia disparar @everyone
  allowed_mentions: { parse: [] }
}

function parseTarget(raw: string) {
  let parsed: URL
  try {
    parsed = new URL(raw.trim())
  } catch {
    return null
  }
  if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname) || parsed.port) return null

  const match = WEBHOOK_PATH.exec(parsed.pathname)
  if (!match) return null

  const [, webhookId, token] = match
  return {
    url: `https://discord.com/api/webhooks/${webhookId}/${token}`,
    hint: `webhook ${webhookId} · token ••••${token!.slice(-4)}`,
  }
}

function findingLine(f: AlertFinding): string {
  const tag = f.inKev ? 'KEV' : f.severity.toUpperCase()
  const id = f.url ? `[${f.canonicalId}](${f.url})` : f.canonicalId
  const fix = f.fixedVersion ? `→ \`${f.fixedVersion}\`` : '(sem correção listada)'
  const dev = f.isDev ? ' · dev' : ''
  return `**[${tag}]** ${id} em \`${f.packageName}@${f.version}\` ${fix}${dev}`
}

function colorFor(findings: AlertFinding[]): number {
  if (findings.some((f) => f.inKev)) return COLORS.kev
  const order: Severity[] = ['critical', 'high', 'medium', 'low']
  const worst = order.find((s) => findings.some((f) => f.severity === s)) ?? 'unknown'
  return COLORS[worst]
}

export function toPayload(message: AlertMessage): DiscordPayload {
  const base = { username: 'Warden', allowed_mentions: { parse: [] as [] } }

  switch (message.kind) {
    case 'test':
      return { ...base, content: `✅ Canal **${message.channelName}** conectado ao Warden.` }

    case 'onboarding': {
      const { critical, high, medium, low, kev } = message.counts
      return {
        ...base,
        embeds: [
          {
            title: `Projeto conectado: ${message.project.name}`,
            ...(message.project.url ? { url: message.project.url } : {}),
            description: [
              'Achados detectados no primeiro scan, incluindo dependências de desenvolvimento:',
              `**${critical}** críticas · **${high}** altas · **${medium}** médias · **${low}** baixas`,
              `Desse inventário, **${kev}** em CISA KEV.`,
            ].join('\n'),
            color: kev > 0 ? COLORS.kev : critical > 0 ? COLORS.critical : COLORS.unknown,
          },
        ],
      }
    }

    case 'new_findings': {
      const shown: string[] = []
      let length = 0
      for (const finding of message.findings.slice(0, MAX_LINES)) {
        let line = findingLine(finding)
        if (!shown.length && line.length > MAX_DESCRIPTION) {
          const tag = finding.inKev ? 'KEV' : finding.severity.toUpperCase()
          line = `**[${tag}]** ${finding.canonicalId}`
          if (line.length > MAX_DESCRIPTION) {
            line = line.slice(0, MAX_DESCRIPTION - 1).replace(/[\uD800-\uDBFF]$/, '') + '…'
          }
        }
        const added = line.length + (shown.length ? 1 : 0)
        if (length + added > MAX_DESCRIPTION) break
        shown.push(line)
        length += added
      }
      const hidden = message.findings.length - shown.length
      return {
        ...base,
        embeds: [
          {
            title: `Novos alertas em ${message.project.name}`,
            ...(message.project.url ? { url: message.project.url } : {}),
            description: shown.join('\n'),
            color: colorFor(message.findings),
            ...(hidden > 0 ? { footer: { text: `+${hidden} outros no painel` } } : {}),
          },
        ],
      }
    }
  }
}

async function post(url: string, payload: DiscordPayload, retried = false): Promise<void> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
    redirect: 'error',
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  })

  if (res.status === 429) {
    const body = (await res.json().catch(() => ({}))) as { retry_after?: number }
    const seconds = Number(body.retry_after ?? res.headers.get('retry-after') ?? 1)
    const retryAfter = Number.isFinite(seconds) && seconds >= 0 ? seconds : 1
    if (!retried && retryAfter <= MAX_RETRY_AFTER_SECONDS) {
      await new Promise((resolve) => setTimeout(resolve, retryAfter * 1000))
      return post(url, payload, true)
    }
    throw new AlertDeliveryError('Discord respondeu 429', true, retryAfter)
  }

  if (!res.ok) {
    const detail = await res.text().catch(() => '')
    throw new AlertDeliveryError(
      `Discord respondeu ${res.status}${detail ? `: ${detail.slice(0, 200)}` : ''}`,
      res.status === 408 || res.status >= 500,
    )
  }
}

// GET no webhook com token devolve os metadados dele sem postar nada no canal
async function verifyTarget(url: string): Promise<void> {
  let res: Response
  try {
    res = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) })
  } catch {
    throw new Error('Não foi possível contatar o Discord para validar o webhook')
  }
  if (res.status === 401 || res.status === 404) {
    throw new Error('Webhook não encontrado no Discord (foi excluído ou a URL está incompleta)')
  }
  if (!res.ok) throw new Error(`Discord respondeu ${res.status} ao validar o webhook`)
}

export const discordProvider: AlertProvider = {
  parseTarget,
  verifyTarget,
  send: (targetUrl, message) => post(targetUrl, toPayload(message)),
}
