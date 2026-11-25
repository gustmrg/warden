import type { FastifyInstance } from 'fastify'
import { parseInventory, storeInventory } from '../services/ingest.js'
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

      const inventory = parseInventory(req.body)
      if (!inventory.ok) {
        return reply.status(422).send({ error: inventory.error, details: inventory.details })
      }

      const commitSha = String(req.headers['x-commit'] ?? 'unknown')
      const result = await storeInventory(auth.project, inventory.components, commitSha, inventory.format)

      if (result.deduplicated) {
        return reply.status(200).send({
          ...result,
          message: 'Inventário idêntico ao snapshot vigente; nada alterado.',
        })
      }
      return reply.status(201).send(result)
    },
  )
}
