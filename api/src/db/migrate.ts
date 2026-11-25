// Aplica as migrações SQL de ./drizzle na inicialização do contêiner (o drizzle-kit não vai para a imagem)
import { drizzle } from 'drizzle-orm/postgres-js'
import { migrate } from 'drizzle-orm/postgres-js/migrator'
import postgres from 'postgres'
import { env } from '../env.js'

const sql = postgres(env.DATABASE_URL, { max: 1 })
await migrate(drizzle(sql), { migrationsFolder: './drizzle' })
await sql.end()
console.log('[warden] Migrações aplicadas')
