const EPSS_API = 'https://api.first.org/data/v1/epss'
const CHUNK_SIZE = 100

interface EpssResponse {
  data?: Array<{ cve?: string; epss?: string }>
}

/**
 * Consulta scores EPSS (probabilidade de exploração em 30 dias) no FIRST.org em lotes.
 */
export async function fetchEpssScores(cves: string[]): Promise<Map<string, number>> {
  const scores = new Map<string, number>()
  const unique = Array.from(new Set(cves.map((c) => c.toUpperCase())))
  if (unique.length === 0) return scores

  for (let i = 0; i < unique.length; i += CHUNK_SIZE) {
    const chunk = unique.slice(i, i + CHUNK_SIZE)
    const url = `${EPSS_API}?cve=${encodeURIComponent(chunk.join(','))}`
    const response = await fetch(url)
    if (!response.ok) {
      throw new Error(`EPSS API falhou (${response.status})`)
    }
    const body = (await response.json()) as EpssResponse
    for (const row of body.data ?? []) {
      if (row.cve && row.epss !== undefined) {
        const parsed = Number.parseFloat(row.epss)
        if (!Number.isNaN(parsed)) scores.set(row.cve.toUpperCase(), parsed)
      }
    }
  }

  return scores
}
