import { desc, eq } from 'drizzle-orm'
import { db } from '../db/index.js'
import { packageVersion, snapshot, snapshotComponent } from '../db/schema.js'
import { evaluateProject, type EvaluationResult } from './evaluator.js'
import {
  cycloneDxSchema,
  hashSbomContent,
  parseCycloneDx,
  type ParsedComponent,
} from './sbom/cyclonedx.js'
import { parseTrivyReport, trivyReportSchema } from './sbom/trivy.js'

export type InventoryFormat = 'cyclonedx' | 'trivy-json'

export type ParseInventoryResult =
  | { ok: true; format: InventoryFormat; components: ParsedComponent[] }
  | { ok: false; error: string; details?: unknown }

/** Aceita CycloneDX JSON ou o relatório JSON do Trivy (que marca dependências de dev). */
export function parseInventory(body: unknown): ParseInventoryResult {
  const obj = body as Record<string, unknown> | null
  if (obj?.bomFormat === 'CycloneDX') {
    const parsed = cycloneDxSchema.safeParse(obj)
    if (!parsed.success) {
      return { ok: false, error: 'SBOM CycloneDX inválido', details: parsed.error.flatten() }
    }
    return { ok: true, format: 'cyclonedx', components: parseCycloneDx(parsed.data) }
  }

  if (obj && typeof obj === 'object' && 'SchemaVersion' in obj) {
    const parsed = trivyReportSchema.safeParse(obj)
    if (!parsed.success) {
      return { ok: false, error: 'Relatório JSON do Trivy inválido', details: parsed.error.flatten() }
    }
    return { ok: true, format: 'trivy-json', components: parseTrivyReport(parsed.data) }
  }

  return {
    ok: false,
    error: 'Formato não reconhecido: envie CycloneDX JSON ou `trivy fs --format json --list-all-pkgs`',
  }
}

export type StoreInventoryResult =
  | { deduplicated: true; snapshotId: string; projectId: string }
  | { deduplicated: false; snapshotId: string; componentsCount: number; evaluation: EvaluationResult }

/**
 * Grava um novo snapshot do inventário (ou descarta se idêntico ao vigente) e avalia o projeto.
 * Usado tanto pelo push (`POST /ingest`) quanto pela coleta pull.
 */
export async function storeInventory(
  proj: { id: string; organizationId: string },
  components: ParsedComponent[],
  commitSha: string,
  source: InventoryFormat,
): Promise<StoreInventoryResult> {
  // Hash do inventário normalizado: os geradores incluem timestamp/serial a cada execução,
  // então o corpo bruto nunca se repetiria
  const contentHash = hashSbomContent(
    JSON.stringify(
      components
        .map((c) => [c.purl, c.manifestPath, c.isDirect, c.isDev, c.introducedBy])
        .sort((a, b) => `${a[0]}::${a[1]}`.localeCompare(`${b[0]}::${b[1]}`)),
    ),
  )

  const [previousSnap] = await db
    .select()
    .from(snapshot)
    .where(eq(snapshot.projectId, proj.id))
    .orderBy(desc(snapshot.receivedAt))
    .limit(1)

  if (previousSnap && previousSnap.contentHash === contentHash) {
    return { deduplicated: true, snapshotId: previousSnap.id, projectId: proj.id }
  }

  const [createdSnap] = await db
    .insert(snapshot)
    .values({
      organizationId: proj.organizationId,
      projectId: proj.id,
      commitSha: commitSha.slice(0, 64),
      contentHash,
      source,
    })
    .returning()

  if (!createdSnap) throw new Error('Falha ao salvar snapshot')

  // Upsert global de package_version e ligação com o snapshot
  for (const comp of components) {
    const [pkg] = await db
      .insert(packageVersion)
      .values({
        purl: comp.purl,
        ecosystem: comp.ecosystem,
        name: comp.name,
        version: comp.version,
      })
      .onConflictDoUpdate({
        target: packageVersion.purl,
        set: { ecosystem: comp.ecosystem }, // no-op para retornar o registro existente
      })
      .returning()

    if (!pkg) continue

    await db
      .insert(snapshotComponent)
      .values({
        snapshotId: createdSnap.id,
        packageVersionId: pkg.id,
        isDirect: comp.isDirect,
        isDev: comp.isDev,
        manifestPath: comp.manifestPath,
        introducedBy: comp.introducedBy,
      })
      .onConflictDoNothing()
  }

  const evaluation = await evaluateProject(proj.id, { isOnboarding: !previousSnap })

  return {
    deduplicated: false,
    snapshotId: createdSnap.id,
    componentsCount: components.length,
    evaluation,
  }
}
