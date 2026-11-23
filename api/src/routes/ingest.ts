import { desc, eq } from 'drizzle-orm'
import type { FastifyInstance } from 'fastify'
import { db } from '../db/index.js'
import { packageVersion, snapshot, snapshotComponent } from '../db/schema.js'
import { evaluateProject } from '../services/evaluator.js'
import {
  cycloneDxSchema,
  hashSbomContent,
  parseCycloneDx,
} from '../services/sbom/cyclonedx.js'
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

      const parsedBom = cycloneDxSchema.safeParse(req.body)
      if (!parsedBom.success) {
        return reply.status(422).send({
          error: 'SBOM CycloneDX inválido',
          details: parsedBom.error.flatten(),
        })
      }

      const commitSha = String(req.headers['x-commit'] ?? 'unknown').slice(0, 64)
      const contentHash = hashSbomContent(JSON.stringify(req.body))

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

      const components = parseCycloneDx(parsedBom.data)

      const [createdSnap] = await db
        .insert(snapshot)
        .values({
          organizationId: auth.project.organizationId,
          projectId: auth.project.id,
          commitSha,
          contentHash,
          source: 'cyclonedx',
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
