import type { Severity } from '../sources/cvss.js'

export interface AlertFinding {
  findingId: string
  canonicalId: string
  packageName: string
  version: string
  fixedVersion: string | null
  severity: Severity
  inKev: boolean
  isDev: boolean
  url: string | null
}

export interface AlertProject {
  name: string
  url: string | null
}

export type SeverityCounts = { critical: number; high: number; medium: number; low: number; kev: number }

/** Mensagem neutra de plataforma; cada provider decide como renderizá-la. */
export type AlertMessage =
  | { kind: 'onboarding'; project: AlertProject; counts: SeverityCounts }
  | { kind: 'new_findings'; project: AlertProject; findings: AlertFinding[] }
  | { kind: 'test'; channelName: string }

export interface AlertProvider {
  /**
   * Valida e normaliza a URL informada pelo usuário. Retorna null se não for um destino
   * aceito pela plataforma — o servidor faz POST nessa URL, então a validação evita SSRF.
   */
  parseTarget(raw: string): { url: string; hint: string } | null
  /** Confirma com a plataforma que o destino existe, sem publicar mensagem. Lança erro legível se não existir. */
  verifyTarget(targetUrl: string): Promise<void>
  send(targetUrl: string, message: AlertMessage): Promise<void>
}

export class AlertDeliveryError extends Error {
  constructor(message: string, readonly retryable: boolean, readonly retryAfterSeconds = 0) {
    super(message)
  }
}
