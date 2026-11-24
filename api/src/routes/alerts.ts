import { and, asc, eq } from 'drizzle-orm'
import type { FastifyInstance } from 'fastify'
import { z } from 'zod'
import { ensureDefaultTenant } from '../db/bootstrap.js'
import { db } from '../db/index.js'
import { alertRule, channelTypeEnum, notificationChannel, project } from '../db/schema.js'
import { providers, sendTestMessage } from '../services/alerts/index.js'
import { encryptSecret, isEncryptionConfigured } from '../services/encryption.js'

const createChannelSchema = z.object({
  type: z.enum(channelTypeEnum.enumValues),
  name: z.string().trim().min(1).max(80),
  webhookUrl: z.string().trim().min(1),
})

const createRuleSchema = z.object({
  projectId: z.string().uuid().nullable(),
  channelId: z.string().uuid(),
  minSeverity: z.enum(['critical', 'high', 'medium', 'low']).default('critical'),
  includeKev: z.boolean().default(true),
  includeDev: z.boolean().default(false),
  notifyOnboarding: z.boolean().default(true),
})

// Nunca expor `webhookUrlEncrypted`: a URL do webhook é uma credencial
const channelColumns = {
  id: notificationChannel.id,
  type: notificationChannel.type,
  name: notificationChannel.name,
  targetHint: notificationChannel.targetHint,
  createdAt: notificationChannel.createdAt,
}

export async function alertRoutes(app: FastifyInstance) {
  app.get('/api/v1/alert-channels', async () => {
    const { organization: org } = await ensureDefaultTenant()
    const channels = await db
      .select(channelColumns)
      .from(notificationChannel)
      .where(eq(notificationChannel.organizationId, org.id))
      .orderBy(asc(notificationChannel.name))
    return { channels }
  })

  app.post('/api/v1/alert-channels', async (req, reply) => {
    const parsed = createChannelSchema.safeParse(req.body)
    if (!parsed.success) {
      return reply.status(400).send({ error: 'Payload inválido', details: parsed.error.flatten() })
    }
    if (!isEncryptionConfigured()) {
      return reply.status(503).send({ error: 'ENCRYPTION_KEY não configurada no servidor' })
    }

    const provider = providers[parsed.data.type]
    const target = provider.parseTarget(parsed.data.webhookUrl)
    if (!target) {
      return reply.status(400).send({ error: `URL de webhook inválida para ${parsed.data.type}` })
    }

    try {
      await provider.verifyTarget(target.url)
    } catch (err) {
      return reply.status(400).send({ error: err instanceof Error ? err.message : 'Webhook inválido' })
    }

    const { organization: org } = await ensureDefaultTenant()
    const [created] = await db
      .insert(notificationChannel)
      .values({
        organizationId: org.id,
        type: parsed.data.type,
        name: parsed.data.name,
        webhookUrlEncrypted: encryptSecret(target.url),
        targetHint: target.hint,
      })
      .returning(channelColumns)

    return reply.status(201).send({ channel: created })
  })

  app.post('/api/v1/alert-channels/:id/test', async (req, reply) => {
    const { id } = req.params as { id: string }
    const [channel] = await db.select().from(notificationChannel).where(eq(notificationChannel.id, id)).limit(1)
    if (!channel) return reply.status(404).send({ error: 'Canal não encontrado' })

    try {
      await sendTestMessage(channel)
      return { sent: true }
    } catch (err) {
      req.log.warn(err, 'Falha no envio de teste do canal')
      return reply.status(502).send({ error: err instanceof Error ? err.message : 'Falha ao enviar mensagem de teste' })
    }
  })

  app.delete('/api/v1/alert-channels/:id', async (req, reply) => {
    const { id } = req.params as { id: string }

    const [inUse] = await db.select({ id: alertRule.id }).from(alertRule).where(eq(alertRule.channelId, id)).limit(1)
    if (inUse) {
      return reply.status(409).send({ error: 'Canal usado por regras de alerta; remova as regras antes.' })
    }

    const [deleted] = await db
      .delete(notificationChannel)
      .where(eq(notificationChannel.id, id))
      .returning({ id: notificationChannel.id })
    if (!deleted) return reply.status(404).send({ error: 'Canal não encontrado' })
    return { deleted: true, id: deleted.id }
  })

  app.get('/api/v1/alert-rules', async () => {
    const { organization: org } = await ensureDefaultTenant()
    const rules = await db
      .select()
      .from(alertRule)
      .where(eq(alertRule.organizationId, org.id))
      .orderBy(asc(alertRule.createdAt))
    return { rules }
  })

  app.post('/api/v1/alert-rules', async (req, reply) => {
    const parsed = createRuleSchema.safeParse(req.body)
    if (!parsed.success) {
      return reply.status(400).send({ error: 'Payload inválido', details: parsed.error.flatten() })
    }

    const { organization: org } = await ensureDefaultTenant()

    const [channel] = await db
      .select({ id: notificationChannel.id })
      .from(notificationChannel)
      .where(and(eq(notificationChannel.id, parsed.data.channelId), eq(notificationChannel.organizationId, org.id)))
      .limit(1)
    if (!channel) return reply.status(400).send({ error: 'Canal não encontrado' })

    if (parsed.data.projectId) {
      const [proj] = await db
        .select({ id: project.id })
        .from(project)
        .where(and(eq(project.id, parsed.data.projectId), eq(project.organizationId, org.id)))
        .limit(1)
      if (!proj) return reply.status(400).send({ error: 'Projeto não encontrado' })
    }

    const [created] = await db
      .insert(alertRule)
      .values({ organizationId: org.id, ...parsed.data })
      .returning()

    return reply.status(201).send({ rule: created })
  })

  app.delete('/api/v1/alert-rules/:id', async (req, reply) => {
    const { id } = req.params as { id: string }
    const [deleted] = await db.delete(alertRule).where(eq(alertRule.id, id)).returning({ id: alertRule.id })
    if (!deleted) return reply.status(404).send({ error: 'Regra não encontrada' })
    return { deleted: true, id: deleted.id }
  })
}
