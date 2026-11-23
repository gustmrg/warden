// Data fixa enquanto o painel usa dados mock: os cálculos de SLA e "há N dias" dependem dela.
export const TODAY_ISO = '2026-11-23'
const TODAY = new Date(`${TODAY_ISO}T09:00:00`)
const DAY_MS = 864e5

const toDate = (iso: string) => new Date(`${iso}T09:00:00`)

export const formatDate = (iso: string) => iso.split('-').reverse().join('/')

export function addDays(iso: string, days: number): string {
  const d = toDate(iso)
  d.setDate(d.getDate() + days)
  return d.toISOString().slice(0, 10)
}

export const daysAgo = (iso: string) => Math.round((TODAY.getTime() - toDate(iso).getTime()) / DAY_MS)
export const daysUntil = (iso: string) => Math.round((toDate(iso).getTime() - TODAY.getTime()) / DAY_MS)

export function relativeDay(iso: string): string {
  const n = daysAgo(iso)
  if (n === 0) return 'hoje'
  if (n === 1) return 'ontem'
  return `há ${n} dias`
}
