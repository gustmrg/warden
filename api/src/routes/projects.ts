import { desc, eq, isNull } from 'drizzle-orm'
import type { FastifyInstance } from 'fastify'
import { z } from 'zod'
import { ensureDefaultTenant } from '../db/bootstrap.js'
import { db } from '../db/index.js'
import { finding, ingestToken, project, snapshot } from '../db/schema.js'
import { createIngestToken } from '../services/tokens.js'

const createProjectSchema = z.object({
  name: z.string().min(1).max(120),
  repoRef: z.string().max(200).optional(),
  scanIntervalHours: z.union([z.literal(6), z.literal(12), z.literal(24)]).default(12),
  staleAfterDays: z.number().int().min(1).max(365).default(14),
  privatePackagePatterns: z.array(z.string()).default([]),
})

const createTokenSchema = z.object({
  name: z.string().min(1).max(80).default('ci'),
})

export async function projectRoutes(app: FastifyInstance) {
  app.get('/api/v1/projects', async () => {
    const projects = await db.select().from(project).orderBy(desc(project.createdAt))

    const enriched = await Promise.all(
      projects.map(async (p) => {
        const [latestSnap] = await db
          .select({
            id: snapshot.id,
            commitSha: snapshot.commitSha,
            receivedAt: snapshot.receivedAt,
          })
          .from(snapshot)
          .where(eq(snapshot.projectId, p.id))
          .orderBy(desc(snapshot.receivedAt))
          .limit(1)

        const openFindings = await db
          .select({ id: finding.id })
          .from(finding)
          .where(eq(finding.projectId, p.id))

        return {
          ...p,
          latestSnapshot: latestSnap ?? null,
          totalFindings: openFindings.length,
        }
      }),
    )

    return { projects: enriched }
  })

  app.post('/api/v1/projects', async (req, reply) => {
    const parsed = createProjectSchema.safeParse(req.body)
    if (!parsed.success) {
      return reply.status(400).send({ error: 'Payload inválido', details: parsed.error.flatten() })
    }

    const { organization: org, group } = await ensureDefaultTenant()

    const [created] = await db
      .insert(project)
      .values({
        organizationId: org.id,
        groupId: group.id,
        name: parsed.data.name,
        repoRef: parsed.data.repoRef ?? null,
        scanIntervalHours: parsed.data.scanIntervalHours,
        staleAfterDays: parsed.data.staleAfterDays,
        privatePackagePatterns: parsed.data.privatePackagePatterns,
      })
      .returning()

    if (!created) return reply.status(500).send({ error: 'Falha ao criar projeto' })

    const { record: tokenRecord, rawToken } = await createIngestToken(created.id, 'default')

    return reply.status(201).send({
      project: created,
      ingestToken: {
        id: tokenRecord.id,
        name: tokenRecord.name,
        tokenPrefix: tokenRecord.tokenPrefix,
        token: rawToken, // retornado apenas na criação
      },
    })
  })

  app.get('/api/v1/projects/:id', async (req, reply) => {
    const { id } = req.params as { id: string }
    const [proj] = await db.select().from(project).where(eq(project.id, id)).limit(1)
    if (!proj) return reply.status(404).send({ error: 'Projeto não encontrado' })

    const tokens = await db
      .select({
        id: ingestToken.id,
        name: ingestToken.name,
        tokenPrefix: ingestToken.tokenPrefix,
        lastUsedAt: ingestToken.lastUsedAt,
        revokedAt: ingestToken.revokedAt,
        createdAt: ingestToken.createdAt,
      })
      .from(ingestToken)
      .where(eq(ingestToken.projectId, id))
      .orderBy(desc(ingestToken.createdAt))

    const [latestSnapshot] = await db
      .select()
      .from(snapshot)
      .where(eq(snapshot.projectId, id))
      .orderBy(desc(snapshot.receivedAt))
      .limit(1)

    return { project: proj, latestSnapshot: latestSnapshot ?? null, tokens }
  })

  app.post('/api/v1/projects/:id/tokens', async (req, reply) => {
    const { id } = req.params as { id: string }
    const [proj] = await db.select().from(project).where(eq(project.id, id)).limit(1)
    if (!proj) return reply.status(404).send({ error: 'Projeto não encontrado' })

    const parsed = createTokenSchema.safeParse(req.body ?? {})
    if (!parsed.success) {
      return reply.status(400).send({ error: 'Payload inválido', details: parsed.error.flatten() })
    }

    const { record, rawToken } = await createIngestToken(id, parsed.data.name)
    return reply.status(201).send({
      id: record.id,
      name: record.name,
      tokenPrefix: record.tokenPrefix,
      token: rawToken,
    })
  })

  app.delete('/api/v1/projects/:id/tokens/:tokenId', async (req, reply) => {
    const { tokenId } = req.params as { id: string; tokenId: string }
    const [updated] = await db
      .update(ingestToken)
      .set({ revokedAt: new Date() })
      .where(eq(ingestToken.id, tokenId))
      .returning()

    if (!updated) return reply.status(404).send({ error: 'Token não encontrado' })
    return { revoked: true, id: updated.id }
  })
}
