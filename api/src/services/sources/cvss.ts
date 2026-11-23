export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }
const AC: Record<string, number> = { L: 0.77, H: 0.44 }
const PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 }
const PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 }
const UI: Record<string, number> = { N: 0.85, R: 0.62 }
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 }

function roundup(input: number): number {
  const intInput = Math.round(input * 100000)
  if (intInput % 10000 === 0) return intInput / 100000
  return (Math.floor(intInput / 10000) + 1) / 10
}

/**
 * Calcula o Base Score CVSS v3.0 / v3.1 a partir do vetor (ex.: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).
 * Retorna null se o vetor não for CVSS v3.x válido.
 */
export function calculateCvssV3Score(vector: string | null | undefined): number | null {
  if (!vector || (!vector.startsWith('CVSS:3.1/') && !vector.startsWith('CVSS:3.0/'))) {
    return null
  }

  const metrics: Record<string, string> = {}
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':')
    if (k && v) metrics[k] = v
  }

  const av = AV[metrics.AV ?? '']
  const ac = AC[metrics.AC ?? '']
  const s = metrics.S
  const pr = s === 'C' ? PR_CHANGED[metrics.PR ?? ''] : PR_UNCHANGED[metrics.PR ?? '']
  const ui = UI[metrics.UI ?? '']
  const c = CIA[metrics.C ?? '']
  const i = CIA[metrics.I ?? '']
  const a = CIA[metrics.A ?? '']

  if (
    av === undefined ||
    ac === undefined ||
    (s !== 'U' && s !== 'C') ||
    pr === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return null
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a)
  const impact =
    s === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)

  if (impact <= 0) return 0

  const exploitability = 8.22 * av * ac * pr * ui
  const raw =
    s === 'U'
      ? Math.min(impact + exploitability, 10)
      : Math.min(1.08 * (impact + exploitability), 10)

  return roundup(raw)
}

export function severityFromScore(score: number | null): Severity {
  if (score === null) return 'unknown'
  if (score >= 9.0) return 'critical'
  if (score >= 7.0) return 'high'
  if (score >= 4.0) return 'medium'
  if (score > 0) return 'low'
  return 'low'
}

export function normalizeSeverityLabel(raw: string | null | undefined): Severity {
  if (!raw) return 'unknown'
  const v = raw.trim().toLowerCase()
  if (v === 'critical') return 'critical'
  if (v === 'high') return 'high'
  if (v === 'medium' || v === 'moderate') return 'medium'
  if (v === 'low') return 'low'
  return 'unknown'
}
