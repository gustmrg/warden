import type { FastifyInstance } from 'fastify'
import { db } from '../db/index.js'
import { sourceSync } from '../db/schema.js'
import { evaluateAllProjects } from '../services/evaluator.js'

export async function syncRoutes(app: FastifyInstance) {
  app.get('/api/v1/sources', async () => {
    const rows = await db.select().from(sourceSync)
    return { sources: rows }
  })

  app.post('/api/v1/sync', async () => {
    const results = await evaluateAllProjects()
    return { syncedProjects: results.length, results }
  })
}
