const KEV_FEED_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

interface KevCatalog {
  catalogVersion?: string
  vulnerabilities?: Array<{ cveID?: string }>
}

/**
 * Baixa o catálogo público CISA KEV e retorna o conjunto de CVE IDs com exploração ativa.
 */
export async function fetchCisaKev(): Promise<{ cves: Set<string>; version: string | null }> {
  const response = await fetch(KEV_FEED_URL)
  if (!response.ok) {
    throw new Error(`CISA KEV falhou (${response.status})`)
  }
  const data = (await response.json()) as KevCatalog
  const cves = new Set<string>()
  for (const item of data.vulnerabilities ?? []) {
    if (item.cveID) cves.add(item.cveID.toUpperCase())
  }
  return { cves, version: data.catalogVersion ?? null }
}
