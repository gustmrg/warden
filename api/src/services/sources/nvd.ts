import { normalizeSeverityLabel, severityFromScore, type Severity } from './cvss.js'

const NVD_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0'

interface NvdCvssMetric {
  type?: 'Primary' | 'Secondary'
  cvssData?: { vectorString?: string; baseScore?: number; baseSeverity?: string }
}

interface NvdResponse {
  vulnerabilities?: Array<{
    cve?: {
      metrics?: {
        cvssMetricV31?: NvdCvssMetric[]
        cvssMetricV30?: NvdCvssMetric[]
        cvssMetricV40?: NvdCvssMetric[]
      }
    }
  }>
}

export interface NvdCvss {
  cvssVector: string | null
  cvssScore: number
  severity: Severity
}

// Limite público da NVD: 5 req/30s sem chave, 50 req/30s com chave. As chamadas são
// serializadas numa fila única com espaçamento fixo para não estourar o limite entre projetos.
let queue: Promise<unknown> = Promise.resolve()
let lastRequestAt = 0

function throttled<T>(intervalMs: number, fn: () => Promise<T>): Promise<T> {
  const run = queue.then(async () => {
    const wait = lastRequestAt + intervalMs - Date.now()
    if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait))
    lastRequestAt = Date.now()
    return fn()
  })
  queue = run.catch(() => undefined)
  return run
}

/**
 * Busca o CVSS de um CVE na NVD. Usado só como fallback quando o OSV não traz severidade
 * (ex.: avisos GO-* cujo único alias é um CVE). Prefere v3.1 > v3.0 > v4.0 e, dentro de
 * cada versão, a métrica Primary (da própria NVD) sobre as Secondary (CNA/CISA-ADP).
 * Retorna null se o CVE não existir, não tiver métrica ou a API falhar.
 */
export async function fetchNvdCvss(cve: string, apiKey?: string): Promise<NvdCvss | null> {
  return throttled(apiKey ? 700 : 6500, async () => {
    try {
      const response = await fetch(`${NVD_API}?cveId=${encodeURIComponent(cve)}`, {
        headers: apiKey ? { apiKey } : undefined,
        // A NVD às vezes trava sem responder; sem timeout isso seguraria o ingest.
        signal: AbortSignal.timeout(15_000),
      })
      if (!response.ok) return null

      const body = (await response.json()) as NvdResponse
      const metrics = body.vulnerabilities?.[0]?.cve?.metrics
      if (!metrics) return null

      for (const list of [metrics.cvssMetricV31, metrics.cvssMetricV30, metrics.cvssMetricV40]) {
        const metric = list?.find((m) => m.type === 'Primary') ?? list?.[0]
        const score = metric?.cvssData?.baseScore
        if (typeof score !== 'number') continue

        const label = normalizeSeverityLabel(metric?.cvssData?.baseSeverity)
        return {
          cvssVector: metric?.cvssData?.vectorString ?? null,
          cvssScore: score,
          severity: label !== 'unknown' ? label : severityFromScore(score),
        }
      }
      return null
    } catch {
      return null
    }
  })
}
