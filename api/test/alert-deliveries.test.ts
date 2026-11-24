import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { test } from 'node:test'
import postgres from 'postgres'
import { migrate } from 'drizzle-orm/postgres-js/migrator'

test('persist, retry and claim Discord deliveries across workers', {
  skip: !process.env.TEST_POSTGRES_URL && 'set TEST_POSTGRES_URL to a PostgreSQL instance allowing CREATE DATABASE',
}, async (t) => {
  const adminUrl = process.env.TEST_POSTGRES_URL!
  const admin = postgres(adminUrl, { max: 1 })
  const database = 'warden_test_' + randomUUID().replaceAll('-', '')
  await admin`create database ${admin(database)}`
  const testUrl = new URL(adminUrl)
  testUrl.pathname = '/' + database
  process.env.DATABASE_URL = testUrl.toString()
  process.env.ENCRYPTION_KEY = randomBytes(32).toString('base64')
  const { db, sql } = await import('../src/db/index.js')
  t.after(async () => {
    await sql.end()
    await admin`drop database ${admin(database)}`
    await admin.end()
  })
  await migrate(db, { migrationsFolder: './drizzle' })
  const { organization, clientGroup, project, notificationChannel, alertRule, alertDelivery } = await import('../src/db/schema.js')
  const { encryptSecret } = await import('../src/services/encryption.js')
  const { enqueueProjectAlerts } = await import('../src/services/alerts/index.js')
  const { deliverNextAlert } = await import('../src/services/alerts/deliveries.js')
  const [org] = await db.insert(organization).values({ name: 'test' }).returning()
  const organizationId = org!.id
  const [group] = await db.insert(clientGroup).values({ name: 'test', organizationId }).returning()
  const [proj] = await db.insert(project).values({ name: 'test', organizationId, groupId: group!.id }).returning()
  const [channel] = await db.insert(notificationChannel).values({
    organizationId, name: 'test', type: 'discord', targetHint: 'test', webhookUrlEncrypted: encryptSecret('https://example.invalid'),
  }).returning()
  await db.insert(alertRule).values({ organizationId, channelId: channel!.id })
  const input = {
    project: proj!, isOnboarding: true, counts: { critical: 1, high: 0, medium: 0, low: 0, kev: 0 }, newFindings: [],
  }
  await assert.rejects(db.transaction(async tx => {
    await enqueueProjectAlerts(tx, input)
    throw new Error('rollback')
  }), /rollback/)
  assert.equal(await deliverNextAlert(), false)
  const enqueue = () => db.transaction(tx => enqueueProjectAlerts(tx, input))
  await enqueue()

  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 503 }))
  assert.equal(await deliverNextAlert(), true)
  const [pending] = await db.select().from(alertDelivery)
  assert.equal(pending!.attempts, 1)
  assert.ok(pending!.nextAttemptAt!.getTime() > Date.now())
  assert.equal(await deliverNextAlert(), false)

  await db.update(alertDelivery).set({ nextAttemptAt: new Date(0) })
  let release!: () => void
  let entered!: () => void
  const blocked = new Promise<void>(resolve => { release = resolve })
  const sending = new Promise<void>(resolve => { entered = resolve })
  fetch.mock.mockImplementation(async () => {
    entered()
    await blocked
    return new Response(null, { status: 204 })
  })
  const first = deliverNextAlert()
  await sending
  try {
    assert.equal(await deliverNextAlert(), false)
  } finally {
    release()
  }
  assert.equal(await first, true)
  assert.equal(fetch.mock.callCount(), 2)
  assert.equal((await db.select().from(alertDelivery)).length, 0)

  await enqueue()
  fetch.mock.mockImplementation(async () => new Response('{"retry_after":120}', { status: 429 }))
  const before = Date.now()
  await deliverNextAlert()
  const [limited] = await db.select().from(alertDelivery)
  assert.ok(limited!.nextAttemptAt!.getTime() >= before + 119_000)

  await db.update(alertDelivery).set({ nextAttemptAt: new Date(0) })
  fetch.mock.mockImplementation(async () => new Response(null, { status: 404 }))
  await deliverNextAlert()
  const [rejected] = await db.select().from(alertDelivery)
  assert.equal(rejected!.nextAttemptAt, null)
  assert.equal(await deliverNextAlert(), false)
})
