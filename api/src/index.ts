import cors from '@fastify/cors'
import fastifyStatic from '@fastify/static'
import Fastify from 'fastify'
import { resolve } from 'node:path'
import { sql } from './db/index.js'
import { env } from './env.js'
import { alertRoutes } from './routes/alerts.js'
import { findingRoutes } from './routes/findings.js'
import { ingestRoutes } from './routes/ingest.js'
import { projectRoutes } from './routes/projects.js'
import { syncRoutes } from './routes/sync.js'
import { startAlertWorker } from './services/alerts/deliveries.js'
import { evaluateAllProjects } from './services/evaluator.js'
import { collectPullProjects } from './services/pull.js'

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

if (env.WEB_DIST_DIR) {
  await app.register(fastifyStatic, { root: resolve(env.WEB_DIST_DIR), wildcard: false })
  // Fallback da SPA: rotas do painel (ex.: /projects/123) devolvem o index.html
  app.setNotFoundHandler((req, reply) => {
    if (req.method === 'GET' && !req.url.startsWith('/api/')) return reply.sendFile('index.html')
    return reply.status(404).send({ error: 'Not found' })
  })
}

async function runScheduledCycle() {
  const collected = await collectPullProjects()
  for (const c of collected) {
    if (!c.ok) app.log.warn({ projectId: c.projectId, error: c.error }, 'Falha na coleta pull')
  }
  // Projetos com inventário novo já foram avaliados pela coleta
  const evaluated = new Set(
    collected.filter((c) => c.ok && !c.result.deduplicated).map((c) => c.projectId),
  )
  await evaluateAllProjects(evaluated)
}

// Agendador em memória para o piloto (processo único)
let timer: NodeJS.Timeout | null = null
if (env.SCAN_INTERVAL_HOURS > 0) {
  const intervalMs = env.SCAN_INTERVAL_HOURS * 60 * 60 * 1000
  timer = setInterval(() => {
    app.log.info('Executando coleta pull e reavaliação agendada de vulnerabilidades...')
    runScheduledCycle().catch((err) => {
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
