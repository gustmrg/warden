import { and, desc, eq, inArray, ne } from 'drizzle-orm'
import { db } from '../db/index.js'
import { env } from '../env.js'
import {
  advisory,
  finding,
  findingEvent,
  organization,
  packageAdvisory,
  packageVersion,
  project,
  snapshot,
  snapshotComponent,
  sourceSync,
} from '../db/schema.js'
import { enqueueProjectAlerts, type ProjectAlertInput } from './alerts/index.js'
import { computeDueAt } from './priority.js'
import { matchesPrivatePattern } from './sbom/cyclonedx.js'
import { fetchEpssScores } from './sources/epss.js'
import { fetchCisaKev } from './sources/kev.js'
import { fetchNvdCvss } from './sources/nvd.js'
import {
  extractFixedVersion,
  extractSeverityAndCvss,
  extractSourceUrl,
  fetchOsvVuln,
  queryOsvBatch,
  resolveCanonicalId,
  type OsvVulnDetail,
} from './sources/osv.js'

const CONCURRENCY = 6

async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length)
  let nextIndex = 0

  async function worker() {
    while (nextIndex < items.length) {
      const idx = nextIndex++
      results[idx] = await fn(items[idx]!)
    }
  }

  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()))
  return results
}

async function upsertSourceSync(source: string, cursor: string | null = null) {
  const now = new Date()
  await db
    .insert(sourceSync)
    .values({ source, lastSyncedAt: now, cursor })
    .onConflictDoUpdate({
      target: sourceSync.source,
      set: { lastSyncedAt: now, cursor },
    })
}

export interface EvaluationResult {
  projectId: string
  projectName: string
  evaluatedPackages: number
  ignoredPrivatePackages: number
  advisoriesSynced: number
  findingsOpened: number
  findingsResolved: number
  findingsReopened: number
  findingsWithdrawn: number
}

/**
 * Avalia o snapshot vigente de um projeto contra OSV.dev + CISA KEV + EPSS
 * e reconcilia a tabela `finding` com trilha de auditoria em `finding_event`.
 */
export async function evaluateProject(
  projectId: string,
  opts: { isOnboarding?: boolean; kevSet?: Set<string> } = {},
): Promise<EvaluationResult> {
  const [proj] = await db.select().from(project).where(eq(project.id, projectId)).limit(1)
  if (!proj) throw new Error(`Projeto não encontrado: ${projectId}`)

  const [org] = await db
    .select()
    .from(organization)
    .where(eq(organization.id, proj.organizationId))
    .limit(1)

  const [latestSnap] = await db
    .select()
    .from(snapshot)
    .where(eq(snapshot.projectId, projectId))
    .orderBy(desc(snapshot.receivedAt))
    .limit(1)

  if (!latestSnap) {
    return {
      projectId,
      projectName: proj.name,
      evaluatedPackages: 0,
      ignoredPrivatePackages: 0,
      advisoriesSynced: 0,
      findingsOpened: 0,
      findingsResolved: 0,
      findingsReopened: 0,
      findingsWithdrawn: 0,
    }
  }

  // 1. Componentes do snapshot vigente
  const components = await db
    .select({
      component: snapshotComponent,
      pkg: packageVersion,
    })
    .from(snapshotComponent)
    .innerJoin(packageVersion, eq(packageVersion.id, snapshotComponent.packageVersionId))
    .where(eq(snapshotComponent.snapshotId, latestSnap.id))

  // Deduplica por packageVersionId mantendo o estado mais conservador (isDev=false se aparecer em prod)
  const pkgMap = new Map<
    string,
    { pkg: typeof packageVersion.$inferSelect; isDev: boolean }
  >()
  for (const row of components) {
    const existing = pkgMap.get(row.pkg.id)
    if (!existing) {
      pkgMap.set(row.pkg.id, { pkg: row.pkg, isDev: row.component.isDev })
    } else {
      existing.isDev = existing.isDev && row.component.isDev
    }
  }

  // 2. Filtra pacotes privados antes de enviar à API pública do OSV
  const patterns = proj.privatePackagePatterns ?? []
  const queryablePackages: Array<{
    packageVersionId: string
    purl: string
    ecosystem: string
    name: string
    version: string
  }> = []
  let ignoredPrivatePackages = 0

  for (const { pkg } of pkgMap.values()) {
    if (matchesPrivatePattern(pkg.name, patterns)) {
      ignoredPrivatePackages++
      continue
    }
    queryablePackages.push({
      packageVersionId: pkg.id,
      purl: pkg.purl,
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      version: pkg.version,
    })
  }

  // 3. Consulta OSV em lote
  const osvMatches = await queryOsvBatch(queryablePackages)
  await upsertSourceSync('osv')

  // Coleta IDs únicos de avisos retornados pelo OSV com suas datas de modificação
  const vulnModifiedById = new Map<string, string>()
  for (const list of osvMatches.values()) {
    for (const m of list) {
      vulnModifiedById.set(m.id, m.modified)
    }
  }

  // 4. Busca detalhes no OSV (deduplicados por ID)
  const vulnIds = Array.from(vulnModifiedById.keys())
  const vulnDetailsById = new Map<string, OsvVulnDetail>()

  if (vulnIds.length > 0) {
    const details = await mapWithConcurrency(vulnIds, CONCURRENCY, (id) => fetchOsvVuln(id))
    for (const detail of details) {
      vulnDetailsById.set(detail.id, detail)
    }
  }

  // 5. Enriquece com CISA KEV e EPSS (via CVEs extraídas de aliases)
  let kevSet = opts.kevSet
  if (!kevSet && vulnIds.length > 0) {
    const kev = await fetchCisaKev()
    kevSet = kev.cves
    await upsertSourceSync('cisa_kev', kev.version)
  }

  const allCves = new Set<string>()
  const canonicalByOsvId = new Map<
    string,
    { canonicalId: string; allAliases: string[]; cves: string[] }
  >()
  for (const [osvId, detail] of vulnDetailsById) {
    const resolved = resolveCanonicalId(detail.id, detail.aliases)
    canonicalByOsvId.set(osvId, resolved)
    for (const cve of resolved.cves) allCves.add(cve)
  }

  const epssMap =
    allCves.size > 0 ? await fetchEpssScores(Array.from(allCves)) : new Map<string, number>()
  if (allCves.size > 0) {
    await upsertSourceSync('epss')
  }

  // 6. Agrupa detalhes por canonicalId e faz upsert em `advisory`
  const advisoryIdByCanonical = new Map<string, typeof advisory.$inferSelect>()
  const groupedByCanonical = new Map<string, OsvVulnDetail[]>()

  for (const [osvId, detail] of vulnDetailsById) {
    const { canonicalId } = canonicalByOsvId.get(osvId)!
    const list = groupedByCanonical.get(canonicalId) ?? []
    list.push(detail)
    groupedByCanonical.set(canonicalId, list)
  }

  // Avisos do Go (GO-*) não trazem CVSS. Quando nenhum aviso do grupo tem severidade,
  // busca os aliases GHSA/CVE no OSV só para extrair a severidade.
  const severityAliasIds = new Set<string>()
  for (const details of groupedByCanonical.values()) {
    if (details.some((d) => extractSeverityAndCvss(d).severity !== 'unknown')) continue
    const fetched = new Set(details.map((d) => d.id))
    for (const alias of details.flatMap((d) => d.aliases ?? [])) {
      if (!fetched.has(alias) && /^(GHSA|CVE)-/.test(alias)) severityAliasIds.add(alias)
    }
  }
  const severityAliasDetails = new Map<string, OsvVulnDetail>()
  await mapWithConcurrency([...severityAliasIds], CONCURRENCY, async (id) => {
    const detail = await fetchOsvVuln(id).catch(() => null)
    if (detail) severityAliasDetails.set(id, detail)
  })

  const severityByCanonical = new Map<string, ReturnType<typeof extractSeverityAndCvss>>()
  for (const [canonicalId, details] of groupedByCanonical) {
    const byRecency = [...details].sort(
      (a, b) => new Date(b.modified).getTime() - new Date(a.modified).getTime(),
    )
    const aliasDetails = details
      .flatMap((d) => [d.id, ...(d.aliases ?? [])])
      .flatMap((a) => severityAliasDetails.get(a) ?? [])
    const found = [...byRecency, ...aliasDetails]
      .map(extractSeverityAndCvss)
      .find((s) => s.severity !== 'unknown')
    if (found) severityByCanonical.set(canonicalId, found)
  }

  // Último recurso: o OSV não tem severidade para o aviso nem para seus aliases. Reaproveita
  // o que uma avaliação anterior já salvou e só então consulta a NVD pelos CVEs, porque o
  // limite da NVD é baixo e a avaliação roda de forma síncrona no ingest.
  const unrated = [...groupedByCanonical.keys()].filter((id) => !severityByCanonical.has(id))
  if (unrated.length > 0) {
    const stored = await db
      .select({
        canonicalId: advisory.canonicalId,
        severity: advisory.severity,
        cvssVector: advisory.cvssVector,
        cvssScore: advisory.cvssScore,
      })
      .from(advisory)
      .where(and(inArray(advisory.canonicalId, unrated), ne(advisory.severity, 'unknown')))
    for (const { canonicalId, ...rest } of stored) severityByCanonical.set(canonicalId, rest)

    let nvdUsed = false
    for (const canonicalId of unrated) {
      if (severityByCanonical.has(canonicalId)) continue
      const cves = new Set(
        groupedByCanonical
          .get(canonicalId)!
          .flatMap((d) => [d.id, ...(d.aliases ?? [])])
          .filter((a) => a.startsWith('CVE-')),
      )
      for (const cve of cves) {
        const nvd = await fetchNvdCvss(cve, env.NVD_API_KEY)
        nvdUsed = true
        if (nvd) {
          severityByCanonical.set(canonicalId, nvd)
          break
        }
      }
    }
    if (nvdUsed) await upsertSourceSync('nvd')
  }

  for (const [canonicalId, details] of groupedByCanonical) {
    // Escolhe o aviso mais recente como base
    const byRecency = [...details].sort(
      (a, b) => new Date(b.modified).getTime() - new Date(a.modified).getTime(),
    )
    const primary = byRecency[0]!

    const mergedAliases = Array.from(
      new Set(details.flatMap((d) => [d.id, ...(d.aliases ?? [])])),
    ).sort()
    const cves = mergedAliases.filter((a) => a.startsWith('CVE-'))
    const inKev = cves.some((c) => kevSet?.has(c.toUpperCase()))

    // Maior EPSS entre os CVEs associados
    let epss: number | null = null
    for (const c of cves) {
      const score = epssMap.get(c.toUpperCase())
      if (score !== undefined && (epss === null || score > epss)) {
        epss = score
      }
    }

    const { cvssVector, cvssScore, severity } =
      severityByCanonical.get(canonicalId) ?? extractSeverityAndCvss(primary)
    const withdrawnAt = primary.withdrawn ? new Date(primary.withdrawn) : null

    const [saved] = await db
      .insert(advisory)
      .values({
        canonicalId,
        aliases: mergedAliases,
        title: primary.summary ?? primary.id,
        summary: primary.details ?? primary.summary ?? '',
        severity,
        cvssVector,
        cvssScore,
        epss,
        inKev,
        publishedAt: primary.published ? new Date(primary.published) : null,
        modifiedAt: new Date(primary.modified),
        withdrawnAt,
        source: 'osv',
        sourceUrl: extractSourceUrl(primary),
        license: 'CC-BY-4.0',
        raw: primary as unknown as Record<string, unknown>,
      })
      .onConflictDoUpdate({
        target: advisory.canonicalId,
        set: {
          aliases: mergedAliases,
          title: primary.summary ?? primary.id,
          summary: primary.details ?? primary.summary ?? '',
          severity,
          cvssVector,
          cvssScore,
          epss,
          inKev,
          modifiedAt: new Date(primary.modified),
          withdrawnAt,
          sourceUrl: extractSourceUrl(primary),
          raw: primary as unknown as Record<string, unknown>,
        },
      })
      .returning()

    if (saved) advisoryIdByCanonical.set(canonicalId, saved)
  }

  // 7. Upsert em `package_advisory` e monta conjunto de achados ativos no snapshot atual
  // Chave: `${packageKey}::${canonicalId}`
  const activeMatches = new Map<
    string,
    {
      packageKey: string
      packageVersionId: string
      pkg: typeof packageVersion.$inferSelect
      isDev: boolean
      adv: typeof advisory.$inferSelect
      fixedVersion: string | null
    }
  >()

  for (const [packageVersionId, matches] of osvMatches) {
    const entry = pkgMap.get(packageVersionId)
    if (!entry) continue

    for (const m of matches) {
      const detail = vulnDetailsById.get(m.id)
      const resolved = canonicalByOsvId.get(m.id)
      if (!detail || !resolved) continue

      const adv = advisoryIdByCanonical.get(resolved.canonicalId)
      if (!adv) continue

      const fixedVersion = extractFixedVersion(
        detail,
        entry.pkg.ecosystem,
        entry.pkg.name,
        entry.pkg.version,
      )

      await db
        .insert(packageAdvisory)
        .values({
          packageVersionId,
          advisoryId: adv.id,
          fixedVersion,
        })
        .onConflictDoUpdate({
          target: [packageAdvisory.packageVersionId, packageAdvisory.advisoryId],
          set: { fixedVersion },
        })

      const packageKey = `${entry.pkg.ecosystem}:${entry.pkg.name}`
      const findingKey = `${packageKey}::${adv.canonicalId}`
      if (!activeMatches.has(findingKey)) {
        activeMatches.set(findingKey, {
          packageKey,
          packageVersionId,
          pkg: entry.pkg,
          isDev: entry.isDev,
          adv,
          fixedVersion,
        })
      }
    }
  }

  return db.transaction(async (tx) => {
    await tx.select({ id: project.id }).from(project).where(eq(project.id, projectId)).for('update')
    // 8. Reconcilia `finding` existentes do projeto
    const existingFindings = await tx
      .select()
      .from(finding)
      .where(eq(finding.projectId, projectId))

    const existingByKey = new Map<string, typeof finding.$inferSelect>()
    for (const f of existingFindings) {
      existingByKey.set(`${f.packageKey}::${f.canonicalAdvisoryId}`, f)
    }

    const now = new Date()
    let findingsOpened = 0
    let findingsResolved = 0
    let findingsReopened = 0
    let findingsWithdrawn = 0

    const newFindings: ProjectAlertInput['newFindings'] = []
    const openCounts = { critical: 0, high: 0, medium: 0, low: 0, kev: 0 }

    // 8a. Para cada vulnerabilidade ativa no snapshot atual
    for (const [key, match] of activeMatches) {
      const existing = existingByKey.get(key)
      const isWithdrawn = match.adv.withdrawnAt !== null

      if (!existing) {
        if (isWithdrawn) continue

        const dueAt = computeDueAt(now, {
          inKev: match.adv.inKev,
          severity: match.adv.severity,
          isDev: match.isDev,
          policy: org?.defaultSlaDaysJson,
        })

        const [created] = await tx
          .insert(finding)
          .values({
            organizationId: proj.organizationId,
            projectId,
            packageKey: match.packageKey,
            packageVersionId: match.packageVersionId,
            canonicalAdvisoryId: match.adv.canonicalId,
            advisoryId: match.adv.id,
            status: 'open',
            firstSeenAt: now,
            dueAt,
          })
          .returning()

        if (created) {
          await tx.insert(findingEvent).values({
            organizationId: proj.organizationId,
            findingId: created.id,
            eventType: 'opened',
            toStatus: 'open',
            note: `Detectada em ${match.pkg.name}@${match.pkg.version}`,
          })
          findingsOpened++

          newFindings.push({
            findingId: created.id,
            canonicalId: match.adv.canonicalId,
            packageName: match.pkg.name,
            version: match.pkg.version,
            fixedVersion: match.fixedVersion,
            severity: match.adv.severity,
            inKev: match.adv.inKev,
            isDev: match.isDev,
          })
        }
      } else {
        // Aviso retirado pela fonte -> status `withdrawn`
        if (isWithdrawn && existing.status !== 'withdrawn') {
          await tx
            .update(finding)
            .set({ status: 'withdrawn', packageVersionId: match.packageVersionId })
            .where(eq(finding.id, existing.id))
          await tx.insert(findingEvent).values({
            organizationId: proj.organizationId,
            findingId: existing.id,
            eventType: 'withdrawn',
            fromStatus: existing.status,
            toStatus: 'withdrawn',
            note: 'Aviso retirado pela fonte (OSV).',
          })
          findingsWithdrawn++
          continue
        }

        // Se estava resolvido e voltou (rollback), reabre
        if (existing.status === 'resolved') {
          await tx
            .update(finding)
            .set({
              status: 'open',
              resolvedAt: null,
              packageVersionId: match.packageVersionId,
            })
            .where(eq(finding.id, existing.id))
          await tx.insert(findingEvent).values({
            organizationId: proj.organizationId,
            findingId: existing.id,
            eventType: 'reopened',
            fromStatus: 'resolved',
            toStatus: 'open',
            note: `Reapareceu em ${match.pkg.name}@${match.pkg.version}`,
          })
          findingsReopened++
        } else if (
          existing.status === 'accepted' &&
          existing.acceptedExpiresAt &&
          existing.acceptedExpiresAt < now
        ) {
          // Risco aceito expirou -> reabre
          await tx
            .update(finding)
            .set({
              status: 'open',
              packageVersionId: match.packageVersionId,
            })
            .where(eq(finding.id, existing.id))
          await tx.insert(findingEvent).values({
            organizationId: proj.organizationId,
            findingId: existing.id,
            eventType: 'acceptance_expired',
            fromStatus: 'accepted',
            toStatus: 'open',
            note: 'Prazo de risco aceito expirou.',
          })
          findingsReopened++
        } else if (existing.packageVersionId !== match.packageVersionId) {
          // Atualiza a versão do pacote preservando `accepted` / `not_applicable` / `open`
          await tx
            .update(finding)
            .set({ packageVersionId: match.packageVersionId })
            .where(eq(finding.id, existing.id))
        }
      }

      if (!isWithdrawn) {
        if (match.adv.inKev) openCounts.kev++
        if (match.adv.severity === 'critical') openCounts.critical++
        else if (match.adv.severity === 'high') openCounts.high++
        else if (match.adv.severity === 'medium') openCounts.medium++
        else if (match.adv.severity === 'low') openCounts.low++
      }
    }

    // 8b. Achados que estavam abertos/aceitos mas não aparecem mais no snapshot -> `resolved`
    for (const [key, existing] of existingByKey) {
      if (activeMatches.has(key)) continue
      if (existing.status === 'resolved' || existing.status === 'withdrawn') continue

      await tx
        .update(finding)
        .set({ status: 'resolved', resolvedAt: now })
        .where(eq(finding.id, existing.id))

      await tx.insert(findingEvent).values({
        organizationId: proj.organizationId,
        findingId: existing.id,
        eventType: 'resolved',
        fromStatus: existing.status,
        toStatus: 'resolved',
        note: 'Dependência atualizada ou removida no novo inventário.',
      })
      findingsResolved++
    }

    await tx
      .update(project)
      .set({ lastEvaluatedAt: now })
      .where(eq(project.id, projectId))

    await enqueueProjectAlerts(tx, {
      project: proj,
      isOnboarding: Boolean(opts.isOnboarding),
      counts: openCounts,
      newFindings,
    })

    return {
      projectId,
      projectName: proj.name,
      evaluatedPackages: queryablePackages.length,
      ignoredPrivatePackages,
      advisoriesSynced: advisoryIdByCanonical.size,
      findingsOpened,
      findingsResolved,
      findingsReopened,
      findingsWithdrawn,
    }
  })
}

/**
 * Reavalia todos os projetos cadastrados (usado pelo agendador e por POST /api/v1/sync).
 * `skip` evita reavaliar projetos que a coleta pull acabou de avaliar no mesmo ciclo.
 */
export async function evaluateAllProjects(skip: Set<string> = new Set()): Promise<EvaluationResult[]> {
  const projects = (await db.select({ id: project.id }).from(project)).filter((p) => !skip.has(p.id))
  if (projects.length === 0) return []

  const kev = await fetchCisaKev()
  await upsertSourceSync('cisa_kev', kev.version)

  const results: EvaluationResult[] = []
  for (const p of projects) {
    const res = await evaluateProject(p.id, { kevSet: kev.cves })
    results.push(res)
  }
  return results
}
