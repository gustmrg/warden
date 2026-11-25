import { desc, eq } from 'drizzle-orm'
import type { FastifyInstance } from 'fastify'
import { z } from 'zod'
import { ensureDefaultTenant } from '../db/bootstrap.js'
import { db } from '../db/index.js'
import {
  clientGroup,
  finding,
  ingestToken,
  packageVersion,
  project,
  snapshot,
  snapshotComponent,
} from '../db/schema.js'
import { collectProject, resolveRepoUrl } from '../services/pull.js'
import { createIngestToken } from '../services/tokens.js'

const createProjectSchema = z.object({
  name: z.string().min(1).max(120),
  repoRef: z.string().max(200).optional(),
  scanIntervalHours: z.union([z.literal(6), z.literal(12), z.literal(24)]).default(12),
  staleAfterDays: z.number().int().min(1).max(365).default(14),
  privatePackagePatterns: z.array(z.string()).default([]),
})

const updateProjectSchema = z.object({
  name: z.string().min(1).max(120).optional(),
  repoRef: z.string().max(200).nullable().optional(),
  collectionMode: z.enum(['push', 'pull']).optional(),
  scanIntervalHours: z.union([z.literal(6), z.literal(12), z.literal(24)]).optional(),
  staleAfterDays: z.number().int().min(1).max(365).optional(),
  privatePackagePatterns: z.array(z.string()).optional(),
})

const createTokenSchema = z.object({
  name: z.string().min(1).max(80).default('ci'),
})

export async function projectRoutes(app: FastifyInstance) {
  app.get('/api/v1/projects', async () => {
    const rows = await db
      .select({
        project,
        groupName: clientGroup.name,
      })
      .from(project)
      .innerJoin(clientGroup, eq(clientGroup.id, project.groupId))
      .orderBy(desc(project.createdAt))

    const enriched = await Promise.all(
      rows.map(async ({ project: p, groupName }) => {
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

        let primaryEcosystem: string | null = null
        let componentsCount = 0
        if (latestSnap) {
          const comps = await db
            .select({ ecosystem: packageVersion.ecosystem })
            .from(snapshotComponent)
            .innerJoin(packageVersion, eq(packageVersion.id, snapshotComponent.packageVersionId))
            .where(eq(snapshotComponent.snapshotId, latestSnap.id))

          componentsCount = comps.length
          const ecoCounts = new Map<string, number>()
          for (const c of comps) {
            ecoCounts.set(c.ecosystem, (ecoCounts.get(c.ecosystem) ?? 0) + 1)
          }
          let maxCount = 0
          for (const [eco, count] of ecoCounts) {
            if (count > maxCount) {
              maxCount = count
              primaryEcosystem = eco
            }
          }
        }

        const openFindings = await db
          .select({ id: finding.id })
          .from(finding)
          .where(eq(finding.projectId, p.id))

        return {
          ...p,
          groupName,
          primaryEcosystem,
          componentsCount,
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
      project: { ...created, groupName: group.name },
      ingestToken: {
        id: tokenRecord.id,
        name: tokenRecord.name,
        tokenPrefix: tokenRecord.tokenPrefix,
        token: rawToken, // retornado apenas na criação
      },
    })
  })

  app.patch('/api/v1/projects/:id', async (req, reply) => {
    const { id } = req.params as { id: string }
    const parsed = updateProjectSchema.safeParse(req.body)
    if (!parsed.success) {
      return reply.status(400).send({ error: 'Payload inválido', details: parsed.error.flatten() })
    }

    const [current] = await db.select().from(project).where(eq(project.id, id)).limit(1)
    if (!current) return reply.status(404).send({ error: 'Projeto não encontrado' })

    const nextMode = parsed.data.collectionMode ?? current.collectionMode
    const nextRepoRef = parsed.data.repoRef !== undefined ? parsed.data.repoRef : current.repoRef
    if (nextMode === 'pull' && !resolveRepoUrl(nextRepoRef)) {
      return reply.status(400).send({
        error: 'Modo pull exige um repositório no formato owner/repo (GitHub) ou uma URL https',
      })
    }

    const [updated] = await db
      .update(project)
      .set(parsed.data)
      .where(eq(project.id, id))
      .returning()

    return { project: updated }
  })

  app.post('/api/v1/projects/:id/collect', async (req, reply) => {
    const { id } = req.params as { id: string }
    const [proj] = await db.select().from(project).where(eq(project.id, id)).limit(1)
    if (!proj) return reply.status(404).send({ error: 'Projeto não encontrado' })
    if (proj.collectionMode !== 'pull') {
      return reply.status(409).send({ error: 'O projeto não está em modo pull' })
    }

    const collected = await collectProject(proj)
    if (!collected.ok) return reply.status(502).send({ error: collected.error })
    return { commitSha: collected.commitSha, ...collected.result }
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

  app.get('/api/v1/projects/:id/dependencies', async (req, reply) => {
    const { id } = req.params as { id: string }
    const [proj] = await db.select().from(project).where(eq(project.id, id)).limit(1)
    if (!proj) return reply.status(404).send({ error: 'Projeto não encontrado' })

    const [latestSnap] = await db
      .select()
      .from(snapshot)
      .where(eq(snapshot.projectId, id))
      .orderBy(desc(snapshot.receivedAt))
      .limit(1)

    if (!latestSnap) {
      return { commitSha: null, receivedAt: null, total: 0, dependencies: [] }
    }

    const comps = await db
      .select({
        component: snapshotComponent,
        pkg: packageVersion,
      })
      .from(snapshotComponent)
      .innerJoin(packageVersion, eq(packageVersion.id, snapshotComponent.packageVersionId))
      .where(eq(snapshotComponent.snapshotId, latestSnap.id))

    const activeFindings = await db
      .select({ packageVersionId: finding.packageVersionId, status: finding.status })
      .from(finding)
      .where(eq(finding.projectId, id))

    const affectedPkgIds = new Set(
      activeFindings.filter((f) => f.status !== 'resolved' && f.status !== 'withdrawn').map((f) => f.packageVersionId),
    )

    const dependencies = comps
      .map(({ component, pkg }) => ({
        purl: pkg.purl,
        ecosystem: pkg.ecosystem,
        name: pkg.name,
        version: pkg.version,
        isDirect: component.isDirect,
        isDev: component.isDev,
        manifestPath: component.manifestPath,
        introducedBy: component.introducedBy,
        affected: affectedPkgIds.has(pkg.id),
      }))
      .sort((a, b) => Number(b.affected) - Number(a.affected) || Number(b.isDirect) - Number(a.isDirect) || a.name.localeCompare(b.name))

    return {
      commitSha: latestSnap.commitSha,
      receivedAt: latestSnap.receivedAt,
      total: dependencies.length,
      dependencies,
    }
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
