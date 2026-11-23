import { createHash, randomBytes } from 'node:crypto'
import { and, eq, isNull } from 'drizzle-orm'
import { db } from '../db/index.js'
import { ingestToken, project } from '../db/schema.js'

const TOKEN_PREFIX_TAG = 'wdn_'

export function hashToken(rawToken: string): string {
  return createHash('sha256').update(rawToken).digest('hex')
}

export async function createIngestToken(projectId: string, name = 'default') {
  const secret = randomBytes(24).toString('base64url')
  const rawToken = `${TOKEN_PREFIX_TAG}${secret}`
  const tokenPrefix = rawToken.slice(0, 12)
  const tokenHash = hashToken(rawToken)

  const [record] = await db
    .insert(ingestToken)
    .values({
      projectId,
      name,
      tokenPrefix,
      tokenHash,
    })
    .returning()

  if (!record) throw new Error('Falha ao gerar token de ingestão')
  return { record, rawToken }
}

export async function authenticateIngestToken(rawToken: string) {
  const tokenHash = hashToken(rawToken)
  const now = new Date()

  const rows = await db
    .select({
      token: ingestToken,
      project,
    })
    .from(ingestToken)
    .innerJoin(project, eq(project.id, ingestToken.projectId))
    .where(and(eq(ingestToken.tokenHash, tokenHash), isNull(ingestToken.revokedAt)))
    .limit(1)

  const match = rows[0]
  if (!match) return null
  if (match.token.expiresAt && match.token.expiresAt < now) return null

  await db
    .update(ingestToken)
    .set({ lastUsedAt: now })
    .where(eq(ingestToken.id, match.token.id))

  return match
}
