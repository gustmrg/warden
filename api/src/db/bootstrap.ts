import { db } from './index.js'
import { clientGroup, organization } from './schema.js'

/**
 * No piloto (sem multi-tenancy nem login), garante que exista uma organização
 * e um grupo padrão para cadastrar projetos imediatamente.
 */
export async function ensureDefaultTenant() {
  let [org] = await db.select().from(organization).limit(1)
  if (!org) {
    const [created] = await db
      .insert(organization)
      .values({ name: 'Organização Padrão' })
      .returning()
    if (!created) throw new Error('Falha ao criar organização padrão')
    org = created
  }

  let [group] = await db.select().from(clientGroup).limit(1)
  if (!group) {
    const [created] = await db
      .insert(clientGroup)
      .values({ organizationId: org.id, name: 'Pessoal' })
      .returning()
    if (!created) throw new Error('Falha ao criar grupo padrão')
    group = created
  }

  return { organization: org, group }
}
