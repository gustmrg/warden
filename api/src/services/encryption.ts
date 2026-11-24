import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { env } from '../env.js'

// Formato armazenado: v1.<iv>.<authTag>.<ciphertext> (base64url). O prefixo de versão
// permite trocar o algoritmo (ex.: AWS KMS) sem perder os valores já gravados.
const VERSION = 'v1'

function getKey(): Buffer {
  if (!env.ENCRYPTION_KEY) {
    throw new Error('ENCRYPTION_KEY não configurada; necessária para armazenar webhooks de alerta')
  }
  return Buffer.from(env.ENCRYPTION_KEY, 'base64')
}

export const isEncryptionConfigured = () => Boolean(env.ENCRYPTION_KEY)

export function encryptSecret(plain: string): string {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', getKey(), iv)
  const ciphertext = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return [VERSION, iv, tag, ciphertext].map((p) => (typeof p === 'string' ? p : p.toString('base64url'))).join('.')
}

export function decryptSecret(stored: string): string {
  const [version, iv, tag, ciphertext] = stored.split('.')
  if (version !== VERSION || !iv || !tag || !ciphertext) throw new Error('Formato de segredo criptografado inválido')

  const decipher = createDecipheriv('aes-256-gcm', getKey(), Buffer.from(iv, 'base64url'))
  decipher.setAuthTag(Buffer.from(tag, 'base64url'))
  return Buffer.concat([decipher.update(Buffer.from(ciphertext, 'base64url')), decipher.final()]).toString('utf8')
}
