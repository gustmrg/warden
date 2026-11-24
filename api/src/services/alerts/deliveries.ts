import { eq, sql } from 'drizzle-orm'
import { db } from '../../db/index.js'
import { alertDelivery, notificationChannel } from '../../db/schema.js'
import { sendToChannel } from './index.js'
import { AlertDeliveryError } from './types.js'

// Lock one delivery until its bounded webhook request and acknowledgement finish.
// A worker crash releases the lock and leaves the delivery available for another worker.
export async function deliverNextAlert(): Promise<boolean> {
  return db.transaction(async (tx) => {
    const [row] = await tx.select({ delivery: alertDelivery, channel: notificationChannel })
      .from(alertDelivery)
      .innerJoin(notificationChannel, eq(alertDelivery.channelId, notificationChannel.id))
      .where(sql`${alertDelivery.nextAttemptAt} <= now()`)
      .orderBy(alertDelivery.nextAttemptAt, alertDelivery.id)
      .limit(1)
      .for('update', { of: alertDelivery, skipLocked: true })
    if (!row) return false

    const { delivery, channel } = row
    try {
      await sendToChannel(channel, delivery.message)
    } catch (error) {
      const attempts = delivery.attempts + 1
      const retryable = !(error instanceof AlertDeliveryError) || error.retryable
      const backoff = Math.min(3600, 30 * 2 ** Math.min(attempts - 1, 7))
      const delay = Math.max(backoff, error instanceof AlertDeliveryError ? error.retryAfterSeconds : 0)
      await tx.update(alertDelivery).set({
        attempts,
        nextAttemptAt: retryable ? sql`clock_timestamp() + ${delay} * interval '1 second'` : null,
      }).where(eq(alertDelivery.id, delivery.id))
      console.warn('[warden] Falha na entrega de alerta', { id: delivery.id, channelId: channel.id, attempts, retryable })
      return true
    }

    await tx.delete(alertDelivery).where(eq(alertDelivery.id, delivery.id))
    return true
  })
}

export function startAlertWorker() {
  let stopped = false
  let timer: NodeJS.Timeout | undefined
  let active: Promise<void>
  async function run() {
    try {
      while (!stopped && await deliverNextAlert()) {
        // Drain all due messages before waiting for the next poll.
      }
    } catch (error) {
      console.error('[warden] Erro ao processar entregas de alerta', error)
    } finally {
      if (!stopped) timer = setTimeout(() => { active = run() }, 5000).unref()
    }
  }
  active = run()
  return async () => {
    stopped = true
    clearTimeout(timer)
    await active
  }
}
