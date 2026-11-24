import 'dotenv/config'
import { z } from 'zod'

const envSchema = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  HOST: z.string().default('0.0.0.0'),
  DATABASE_URL: z.string().min(1).default('postgresql://warden:warden@localhost:5432/warden'),
  SCAN_INTERVAL_HOURS: z.coerce.number().min(0).default(12),
  ALERT_WEBHOOK_URL: z.string().url().optional(),
  ALERT_WEBHOOK_TYPE: z.enum(['slack', 'discord']).default('discord'),
  NVD_API_KEY: z.string().min(1).optional(),
})

export const env = envSchema.parse(process.env)
