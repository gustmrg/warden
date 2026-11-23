import { calculateCvssV3Score, normalizeSeverityLabel, severityFromScore, type Severity } from './cvss.js'

const OSV_API = 'https://api.osv.dev/v1'
const BATCH_LIMIT = 1000

export interface OsvQueryPackage {
  packageVersionId: string
  purl: string
  ecosystem: string
  name: string
  version: string
}

export interface OsvBatchMatch {
  id: string
  modified: string
}

export interface OsvVulnDetail {
  id: string
  summary?: string
  details?: string
  aliases?: string[]
  modified: string
  published?: string
  withdrawn?: string
  severity?: Array<{ type: string; score: string }>
  references?: Array<{ type: string; url: string }>
  database_specific?: { severity?: string }
  affected?: Array<{
    package?: { ecosystem?: string; name?: string; purl?: string }
    ranges?: Array<{
      type: string
      events?: Array<{ introduced?: string; fixed?: string; last_affected?: string }>
    }>
  }>
}

/**
 * Consulta o OSV.dev em lotes de até 1000 pacotes via POST /v1/querybatch.
 * Retorna mapa packageVersionId -> lista de avisos (id, modified).
 */
export async function queryOsvBatch(
  packages: OsvQueryPackage[],
): Promise<Map<string, OsvBatchMatch[]>> {
  const result = new Map<string, OsvBatchMatch[]>()
  if (packages.length === 0) return result

  for (let i = 0; i < packages.length; i += BATCH_LIMIT) {
    const chunk = packages.slice(i, i + BATCH_LIMIT)
    const queries = chunk.map((p) => ({
      package: { purl: p.purl },
    }))

    const response = await fetch(`${OSV_API}/querybatch`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries }),
    })

    if (!response.ok) {
      throw new Error(`OSV querybatch falhou (${response.status}): ${await response.text()}`)
    }

    const data = (await response.json()) as {
      results?: Array<{ vulns?: OsvBatchMatch[] }>
    }

    const items = data.results ?? []
    for (let j = 0; j < chunk.length; j++) {
      const pkg = chunk[j]
      const vulns = items[j]?.vulns ?? []
      if (pkg && vulns.length > 0) {
        result.set(pkg.packageVersionId, vulns)
      }
    }
  }

  return result
}

export async function fetchOsvVuln(id: string): Promise<OsvVulnDetail> {
  const response = await fetch(`${OSV_API}/vulns/${encodeURIComponent(id)}`)
  if (!response.ok) {
    throw new Error(`OSV GET /vulns/${id} falhou (${response.status})`)
  }
  return (await response.json()) as OsvVulnDetail
}

/**
 * Escolhe um identificador canônico único para deduplicar avisos (ex.: GHSA + PYSEC -> CVE).
 * Prioriza CVE-* (menor alfabeticamente se houver múltiplos), depois GHSA-*, senão o próprio ID.
 */
export function resolveCanonicalId(id: string, aliases: string[] = []): {
  canonicalId: string
  allAliases: string[]
  cves: string[]
} {
  const unique = Array.from(new Set([id, ...aliases])).sort()
  const cves = unique.filter((a) => a.startsWith('CVE-'))
  const ghsas = unique.filter((a) => a.startsWith('GHSA-'))
  const canonicalId = cves[0] ?? ghsas[0] ?? id
  return { canonicalId, allAliases: unique, cves }
}

export function extractSeverityAndCvss(vuln: OsvVulnDetail): {
  cvssVector: string | null
  cvssScore: number | null
  severity: Severity
} {
  const v3Entry = vuln.severity?.find((s) => s.type === 'CVSS_V3')
  const anyEntry = v3Entry ?? vuln.severity?.[0]
  const cvssVector = anyEntry?.score ?? null
  const cvssScore = calculateCvssV3Score(cvssVector)

  let severity: Severity = severityFromScore(cvssScore)
  if (severity === 'unknown' && vuln.database_specific?.severity) {
    severity = normalizeSeverityLabel(vuln.database_specific.severity)
  }

  return { cvssVector, cvssScore, severity }
}

function parseNumericVersion(v: string): { nums: number[]; pre: string | null } | null {
  const cleaned = v.trim().replace(/^v/i, '')
  const [core, ...rest] = cleaned.split('-')
  if (!core) return null
  const parts = core.split('.')
  if (parts.length === 0 || parts.some((p) => !/^\d+$/.test(p))) return null
  return {
    nums: parts.map((p) => Number.parseInt(p, 10)),
    pre: rest.length > 0 ? rest.join('-') : null,
  }
}

/**
 * Compara duas versões numéricas/semver (retorna <0 se a<b, 0 se igual, >0 se a>b, ou null se não comparável).
 */
export function compareVersions(a: string, b: string): number | null {
  const pa = parseNumericVersion(a)
  const pb = parseNumericVersion(b)
  if (!pa || !pb) return null

  const len = Math.max(pa.nums.length, pb.nums.length)
  for (let i = 0; i < len; i++) {
    const na = pa.nums[i] ?? 0
    const nb = pb.nums[i] ?? 0
    if (na !== nb) return na - nb
  }
  if (pa.pre === pb.pre) return 0
  if (pa.pre === null) return 1
  if (pb.pre === null) return -1
  return pa.pre.localeCompare(pb.pre)
}

export function extractFixedVersion(
  vuln: OsvVulnDetail,
  ecosystem: string,
  packageName: string,
  installedVersion?: string,
): string | null {
  const targetEco = ecosystem.toLowerCase()
  const targetName = packageName.toLowerCase()

  const ranges: Array<{ introduced: string | null; fixed: string }> = []

  for (const aff of vuln.affected ?? []) {
    const eco = aff.package?.ecosystem?.toLowerCase()
    const name = aff.package?.name?.toLowerCase()
    if (eco && eco !== targetEco) continue
    if (name && name !== targetName) continue

    for (const range of aff.ranges ?? []) {
      let currentIntroduced: string | null = null
      for (const ev of range.events ?? []) {
        if (ev.introduced !== undefined) {
          currentIntroduced = ev.introduced
        } else if (ev.fixed) {
          ranges.push({ introduced: currentIntroduced, fixed: ev.fixed })
        }
      }
    }
  }

  if (ranges.length === 0) return null

  if (installedVersion) {
    // 1. Preferir o range que efetivamente contém a versão instalada (introduced <= installed < fixed)
    const matching = ranges.filter((r) => {
      const cmpFixed = compareVersions(installedVersion, r.fixed)
      if (cmpFixed === null || cmpFixed >= 0) return false
      if (!r.introduced || r.introduced === '0') return true
      const cmpIntro = compareVersions(installedVersion, r.introduced)
      return cmpIntro !== null && cmpIntro >= 0
    })
    if (matching.length > 0) {
      matching.sort((a, b) => compareVersions(a.fixed, b.fixed) ?? 0)
      return matching[0]!.fixed
    }

    // 2. Fallback: menor versão corrigida estritamente maior que a instalada
    const higher = ranges.filter((r) => {
      const cmp = compareVersions(r.fixed, installedVersion)
      return cmp !== null && cmp > 0
    })
    if (higher.length > 0) {
      higher.sort((a, b) => compareVersions(a.fixed, b.fixed) ?? 0)
      return higher[0]!.fixed
    }
  }

  return ranges[0]!.fixed
}

export function extractSourceUrl(vuln: OsvVulnDetail): string {
  const advisoryRef = vuln.references?.find((r) => r.type === 'ADVISORY')
  return advisoryRef?.url ?? `https://osv.dev/vulnerability/${vuln.id}`
}
