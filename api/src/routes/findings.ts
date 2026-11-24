import { and, desc, eq } from 'drizzle-orm'
import type { FastifyInstance } from 'fastify'
import { z } from 'zod'
import { db } from '../db/index.js'
import {
  advisory,
  finding,
  findingEvent,
  packageAdvisory,
  packageVersion,
  project,
  snapshot,
  snapshotComponent,
} from '../db/schema.js'
import { compareFindingPriority } from '../services/priority.js'

const externalIssueUrlSchema = z
  .string()
  .trim()
  .url('URL do ticket inválida')
  .refine((u) => /^https?:\/\//i.test(u), 'URL do ticket deve começar com http:// ou https://')

const triageSchema = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('accepted'),
    justification: z.string().min(5, 'Justificativa obrigatória'),
    acceptedExpiresAt: z.string().datetime(),
    decidedBy: z.string().min(1).default('piloto'),
  }),
  z.object({
    status: z.literal('not_applicable'),
    justification: z.string().min(5, 'Justificativa obrigatória'),
    decidedBy: z.string().min(1).default('piloto'),
  }),
  z.object({
    status: z.literal('open'),
    note: z.string().optional(),
  }),
])

const linkTicketSchema = z.object({
  externalIssueUrl: externalIssueUrlSchema.nullable(),
  decidedBy: z.string().min(1).optional(),
})

export const patchFindingSchema = z.union([triageSchema, linkTicketSchema])

export async function findingRoutes(app: FastifyInstance) {
  app.get('/api/v1/findings', async (req) => {
    const q = req.query as {
      projectId?: string
      status?: string
      severity?: string
      isDev?: string
      inKev?: string
      search?: string
    }

    const rows = await db
      .select({
        finding,
        adv: advisory,
        pkg: packageVersion,
        proj: project,
        pkgAdv: packageAdvisory,
      })
      .from(finding)
      .innerJoin(advisory, eq(advisory.id, finding.advisoryId))
      .innerJoin(packageVersion, eq(packageVersion.id, finding.packageVersionId))
      .innerJoin(project, eq(project.id, finding.projectId))
      .leftJoin(
        packageAdvisory,
        and(
          eq(packageAdvisory.packageVersionId, finding.packageVersionId),
          eq(packageAdvisory.advisoryId, finding.advisoryId),
        ),
      )

    // Carrega o snapshot vigente por projeto para trazer isDirect / isDev / manifestPath / introducedBy
    const projectIds = Array.from(new Set(rows.map((r) => r.proj.id)))
    const latestCompByProjPkg = new Map<
      string,
      { isDirect: boolean; isDev: boolean; manifestPath: string; introducedBy: string | null }
    >()

    for (const pid of projectIds) {
      const [latestSnap] = await db
        .select({ id: snapshot.id })
        .from(snapshot)
        .where(eq(snapshot.projectId, pid))
        .orderBy(desc(snapshot.receivedAt))
        .limit(1)

      if (!latestSnap) continue

      const comps = await db
        .select()
        .from(snapshotComponent)
        .where(eq(snapshotComponent.snapshotId, latestSnap.id))

      for (const c of comps) {
        const key = `${pid}::${c.packageVersionId}`
        const existing = latestCompByProjPkg.get(key)
        if (!existing || (!c.isDev && existing.isDev)) {
          latestCompByProjPkg.set(key, {
            isDirect: c.isDirect,
            isDev: c.isDev,
            manifestPath: c.manifestPath,
            introducedBy: c.introducedBy,
          })
        }
      }
    }

    const allEvents = await db
      .select()
      .from(findingEvent)
      .orderBy(findingEvent.createdAt)

    const eventsByFinding = new Map<string, Array<{ date: string; text: string }>>()
    for (const ev of allEvents) {
      const list = eventsByFinding.get(ev.findingId) ?? []
      list.push({
        date: ev.createdAt.toISOString(),
        text: ev.note ?? `${ev.eventType}${ev.toStatus ? ` → ${ev.toStatus}` : ''}`,
      })
      eventsByFinding.set(ev.findingId, list)
    }

    const search = q.search?.trim().toLowerCase()

    const items = rows
      .map((r) => {
        const comp = latestCompByProjPkg.get(`${r.proj.id}::${r.pkg.id}`)
        return {
          id: r.finding.id,
          projectId: r.proj.id,
          projectName: r.proj.name,
          status: r.finding.status,
          firstSeenAt: r.finding.firstSeenAt,
          resolvedAt: r.finding.resolvedAt,
          dueAt: r.finding.dueAt,
          acceptedExpiresAt: r.finding.acceptedExpiresAt,
          decidedBy: r.finding.decidedBy,
          justification: r.finding.justification,
          externalIssueUrl: r.finding.externalIssueUrl,
          events: eventsByFinding.get(r.finding.id) ?? [],
          package: {
            purl: r.pkg.purl,
            ecosystem: r.pkg.ecosystem,
            name: r.pkg.name,
            version: r.pkg.version,
            fixedVersion: r.pkgAdv?.fixedVersion ?? null,
          },
          component: {
            isDirect: comp?.isDirect ?? false,
            isDev: comp?.isDev ?? false,
            manifestPath: comp?.manifestPath ?? '',
            introducedBy: comp?.introducedBy ?? null,
          },
          advisory: {
            canonicalId: r.adv.canonicalId,
            aliases: r.adv.aliases,
            title: r.adv.title,
            summary: r.adv.summary,
            severity: r.adv.severity,
            cvssScore: r.adv.cvssScore,
            cvssVector: r.adv.cvssVector,
            epss: r.adv.epss,
            inKev: r.adv.inKev,
            publishedAt: r.adv.publishedAt,
            sourceUrl: r.adv.sourceUrl,
          },
        }
      })
      .filter((item) => {
        if (q.projectId && item.projectId !== q.projectId) return false
        if (q.status && q.status !== 'all' && item.status !== q.status) return false
        if (!q.status && item.status !== 'open') return false
        if (q.severity && item.advisory.severity !== q.severity) return false
        if (q.isDev === 'true' && !item.component.isDev) return false
        if (q.isDev === 'false' && item.component.isDev) return false
        if (q.inKev === 'true' && !item.advisory.inKev) return false
        if (search) {
          const hay =
            `${item.package.name} ${item.advisory.canonicalId} ${item.advisory.title} ${item.projectName}`.toLowerCase()
          if (!hay.includes(search)) return false
        }
        return true
      })
      .sort((a, b) =>
        compareFindingPriority(
          {
            inKev: a.advisory.inKev,
            severity: a.advisory.severity,
            epss: a.advisory.epss,
            isDev: a.component.isDev,
          },
          {
            inKev: b.advisory.inKev,
            severity: b.advisory.severity,
            epss: b.advisory.epss,
            isDev: b.component.isDev,
          },
        ),
      )

    return { total: items.length, findings: items }
  })

  app.get('/api/v1/findings/:id', async (req, reply) => {
    const { id } = req.params as { id: string }

    const [row] = await db
      .select({
        finding,
        adv: advisory,
        pkg: packageVersion,
        proj: project,
        pkgAdv: packageAdvisory,
      })
      .from(finding)
      .innerJoin(advisory, eq(advisory.id, finding.advisoryId))
      .innerJoin(packageVersion, eq(packageVersion.id, finding.packageVersionId))
      .innerJoin(project, eq(project.id, finding.projectId))
      .leftJoin(
        packageAdvisory,
        and(
          eq(packageAdvisory.packageVersionId, finding.packageVersionId),
          eq(packageAdvisory.advisoryId, finding.advisoryId),
        ),
      )
      .where(eq(finding.id, id))
      .limit(1)

    if (!row) return reply.status(404).send({ error: 'Achado não encontrado' })

    const events = await db
      .select()
      .from(findingEvent)
      .where(eq(findingEvent.findingId, id))
      .orderBy(desc(findingEvent.createdAt))

    return {
      finding: row.finding,
      project: { id: row.proj.id, name: row.proj.name },
      package: { ...row.pkg, fixedVersion: row.pkgAdv?.fixedVersion ?? null },
      advisory: row.adv,
      events,
    }
  })

  app.patch('/api/v1/findings/:id', async (req, reply) => {
    const { id } = req.params as { id: string }
    const parsed = patchFindingSchema.safeParse(req.body)
    if (!parsed.success) {
      return reply.status(400).send({ error: 'Payload inválido', details: parsed.error.flatten() })
    }

    const [existing] = await db.select().from(finding).where(eq(finding.id, id)).limit(1)
    if (!existing) return reply.status(404).send({ error: 'Achado não encontrado' })

    const data = parsed.data

    if ('externalIssueUrl' in data) {
      const [updated] = await db
        .update(finding)
        .set({ externalIssueUrl: data.externalIssueUrl })
        .where(eq(finding.id, id))
        .returning()

      const actorSuffix = data.decidedBy ? ` (${data.decidedBy})` : ''
      await db.insert(findingEvent).values({
        organizationId: existing.organizationId,
        findingId: existing.id,
        eventType: data.externalIssueUrl ? 'ticket_linked' : 'ticket_unlinked',
        fromStatus: existing.status,
        toStatus: existing.status,
        note: data.externalIssueUrl
          ? `Ticket externo vinculado${actorSuffix}: ${data.externalIssueUrl}`
          : `Ticket externo desvinculado${actorSuffix}.`,
      })

      return { finding: updated }
    }

    const updatePatch =
      data.status === 'accepted'
        ? {
            status: 'accepted' as const,
            justification: data.justification,
            acceptedExpiresAt: new Date(data.acceptedExpiresAt),
            decidedBy: data.decidedBy,
          }
        : data.status === 'not_applicable'
          ? {
              status: 'not_applicable' as const,
              justification: data.justification,
              acceptedExpiresAt: null,
              decidedBy: data.decidedBy,
            }
          : {
              status: 'open' as const,
              acceptedExpiresAt: null,
            }

    const [updated] = await db
      .update(finding)
      .set(updatePatch)
      .where(eq(finding.id, id))
      .returning()

    await db.insert(findingEvent).values({
      organizationId: existing.organizationId,
      findingId: existing.id,
      eventType: `triage_${data.status}`,
      fromStatus: existing.status,
      toStatus: data.status,
      note: 'justification' in data ? data.justification : (data.note ?? null),
    })

    return { finding: updated }
  })
}
