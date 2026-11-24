import { desc, eq } from 'drizzle-orm'
import type { FastifyInstance } from 'fastify'
import { db } from '../db/index.js'
import { packageVersion, snapshot, snapshotComponent } from '../db/schema.js'
import { evaluateProject } from '../services/evaluator.js'
import {
  cycloneDxSchema,
  hashSbomContent,
  parseCycloneDx,
  type ParsedComponent,
} from '../services/sbom/cyclonedx.js'
import { parseTrivyReport, trivyReportSchema } from '../services/sbom/trivy.js'
import { authenticateIngestToken } from '../services/tokens.js'

export async function ingestRoutes(app: FastifyInstance) {
  app.post(
    '/api/v1/ingest',
    {
      bodyLimit: 25 * 1024 * 1024, // 25 MiB para SBOMs grandes
    },
    async (req, reply) => {
      const authHeader = req.headers.authorization
      if (!authHeader?.startsWith('Bearer ')) {
        return reply.status(401).send({ error: 'Header Authorization: Bearer <token> obrigatório' })
      }

      const rawToken = authHeader.slice('Bearer '.length).trim()
      const auth = await authenticateIngestToken(rawToken)
      if (!auth) {
        return reply.status(401).send({ error: 'Token inválido, expirado ou revogado' })
      }

      // Aceita CycloneDX JSON ou o relatório JSON do Trivy (que marca dependências de dev)
      const body = req.body as Record<string, unknown> | null
      const format =
        body?.bomFormat === 'CycloneDX'
          ? 'cyclonedx'
          : body && 'SchemaVersion' in body
            ? 'trivy-json'
            : null
      if (!format) {
        return reply.status(422).send({
          error: 'Formato não reconhecido: envie CycloneDX JSON ou `trivy fs --format json --list-all-pkgs`',
        })
      }

      let components: ParsedComponent[]
      if (format === 'cyclonedx') {
        const parsed = cycloneDxSchema.safeParse(body)
        if (!parsed.success) {
          return reply.status(422).send({ error: 'SBOM CycloneDX inválido', details: parsed.error.flatten() })
        }
        components = parseCycloneDx(parsed.data)
      } else {
        const parsed = trivyReportSchema.safeParse(body)
        if (!parsed.success) {
          return reply.status(422).send({ error: 'Relatório JSON do Trivy inválido', details: parsed.error.flatten() })
        }
        components = parseTrivyReport(parsed.data)
      }

      const commitSha = String(req.headers['x-commit'] ?? 'unknown').slice(0, 64)
      // Hash do inventário normalizado: os geradores incluem timestamp/serial a cada execução,
      // então o corpo bruto nunca se repetiria
      const contentHash = hashSbomContent(
        JSON.stringify(
          components
            .map((c) => [c.purl, c.manifestPath, c.isDirect, c.isDev, c.introducedBy])
            .sort((a, b) => `${a[0]}::${a[1]}`.localeCompare(`${b[0]}::${b[1]}`)),
        ),
      )

      // Verifica se já existe snapshot anterior (para onboarding vs. deduplicação)
      const [previousSnap] = await db
        .select()
        .from(snapshot)
        .where(eq(snapshot.projectId, auth.project.id))
        .orderBy(desc(snapshot.receivedAt))
        .limit(1)

      if (previousSnap && previousSnap.contentHash === contentHash) {
        return reply.status(200).send({
          deduplicated: true,
          snapshotId: previousSnap.id,
          projectId: auth.project.id,
          message: 'Inventário idêntico ao snapshot vigente; nada alterado.',
        })
      }

      const [createdSnap] = await db
        .insert(snapshot)
        .values({
          organizationId: auth.project.organizationId,
          projectId: auth.project.id,
          commitSha,
          contentHash,
          source: format,
        })
        .returning()

      if (!createdSnap) {
        return reply.status(500).send({ error: 'Falha ao salvar snapshot' })
      }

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

      const evaluation = await evaluateProject(auth.project.id, {
        isOnboarding: !previousSnap,
      })

      return reply.status(201).send({
        deduplicated: false,
        snapshotId: createdSnap.id,
        componentsCount: components.length,
        evaluation,
      })
    },
  )
}
