import { DEFAULT_SLA_POLICY, type SlaPolicy } from '../db/schema.js'
import type { Severity } from './sources/cvss.js'

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  unknown: 0,
}

export function computeDueAt(
  firstSeenAt: Date,
  opts: { inKev: boolean; severity: Severity; isDev: boolean; policy?: SlaPolicy },
): Date | null {
  if (opts.isDev) return null
  const policy = opts.policy ?? DEFAULT_SLA_POLICY
  const days = opts.inKev
    ? policy.kev
    : opts.severity === 'unknown'
      ? null
      : policy[opts.severity]

  if (days === null) return null
  return new Date(firstSeenAt.getTime() + days * 24 * 60 * 60 * 1000)
}

export interface PrioritizableFinding {
  inKev: boolean
  severity: Severity
  epss: number | null
  isDev: boolean
}

/**
 * Priorização determinística (docs/projeto.md §6):
 * 1. in_kev = true
 * 2. EPSS >= 0.10 combinado com Crítica/Alta em produção
 * 3. Produção antes de dev
 * 4. Severidade decrescente
 * 5. EPSS decrescente
 */
export function compareFindingPriority(a: PrioritizableFinding, b: PrioritizableFinding): number {
  const epssA = a.epss ?? 0
  const epssB = b.epss ?? 0
  const hot = (x: PrioritizableFinding, epss: number) =>
    !x.isDev && epss >= 0.1 && SEVERITY_RANK[x.severity] >= 3 ? 1 : 0

  return (
    Number(b.inKev) - Number(a.inKev) ||
    hot(b, epssB) - hot(a, epssA) ||
    Number(a.isDev) - Number(b.isDev) ||
    SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
    epssB - epssA
  )
}
