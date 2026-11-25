import 'dotenv/config'
import { z } from 'zod'

const envSchema = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  HOST: z.string().default('0.0.0.0'),
  DATABASE_URL: z.string().min(1).default('postgresql://warden:warden@localhost:5432/warden'),
  SCAN_INTERVAL_HOURS: z.coerce.number().min(0).default(12),
  NVD_API_KEY: z.string().min(1).optional(),
  ENCRYPTION_KEY: z
    .string()
    .refine((v) => Buffer.from(v, 'base64').length === 32, 'ENCRYPTION_KEY deve ter 32 bytes em base64')
    .optional(),
  PUBLIC_WEB_URL: z.string().url().optional(),
  // PAT de leitura usado pelo modo pull para repositórios privados do GitHub
  GITHUB_TOKEN: z.string().min(1).optional(),
  // Diretório do build do painel (web/dist); quando definido, a API também serve o frontend
  WEB_DIST_DIR: z.string().min(1).optional(),
})

export const env = envSchema.parse(process.env)
