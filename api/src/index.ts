import cors from '@fastify/cors'
import Fastify from 'fastify'
import { sql } from './db/index.js'
import { env } from './env.js'
import { alertRoutes } from './routes/alerts.js'
import { findingRoutes } from './routes/findings.js'
import { ingestRoutes } from './routes/ingest.js'
import { projectRoutes } from './routes/projects.js'
import { syncRoutes } from './routes/sync.js'
import { startAlertWorker } from './services/alerts/deliveries.js'
import { evaluateAllProjects } from './services/evaluator.js'

const app = Fastify({ logger: true })

await app.register(cors, { origin: true })

app.get('/health', async (_req, reply) => {
  try {
    await sql`select 1`
    return { ok: true, db: 'connected' }
  } catch (err) {
    app.log.error(err)
    return reply.status(503).send({ ok: false, db: 'disconnected' })
  }
})

await app.register(projectRoutes)
await app.register(ingestRoutes)
await app.register(findingRoutes)
await app.register(syncRoutes)
await app.register(alertRoutes)

// Agendador em memória para o piloto (processo único)
let timer: NodeJS.Timeout | null = null
if (env.SCAN_INTERVAL_HOURS > 0) {
  const intervalMs = env.SCAN_INTERVAL_HOURS * 60 * 60 * 1000
  timer = setInterval(() => {
    app.log.info('Executando reavaliação agendada de vulnerabilidades...')
    evaluateAllProjects().catch((err) => {
      app.log.error(err, 'Erro na reavaliação agendada')
    })
  }, intervalMs)
  timer.unref()
}

const stopAlertWorker = startAlertWorker()

const shutdown = async () => {
  if (timer) clearInterval(timer)
  await app.close()
  await stopAlertWorker()
  await sql.end()
  process.exit(0)
}

process.on('SIGINT', shutdown)
process.on('SIGTERM', shutdown)

await app.listen({ port: env.PORT, host: env.HOST })
