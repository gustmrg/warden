const DAY_MS = 864e5

export const TODAY_ISO = new Date().toISOString().slice(0, 10)

const toDateOnly = (iso: string) => iso.slice(0, 10)
const toDate = (iso: string) => new Date(`${toDateOnly(iso)}T09:00:00`)

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  return toDateOnly(iso).split('-').reverse().join('/')
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return 'Nunca'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return formatDate(iso)
  return d.toLocaleString('pt-BR', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function addDays(iso: string, days: number): string {
  const d = toDate(iso)
  d.setDate(d.getDate() + days)
  return d.toISOString().slice(0, 10)
}

export function daysAgo(iso: string | null | undefined): number {
  if (!iso) return 0
  const today = toDate(TODAY_ISO)
  return Math.round((today.getTime() - toDate(iso).getTime()) / DAY_MS)
}

export function daysUntil(iso: string | null | undefined): number {
  if (!iso) return 0
  const today = toDate(TODAY_ISO)
  return Math.round((toDate(iso).getTime() - today.getTime()) / DAY_MS)
}

export function relativeDay(iso: string | null | undefined): string {
  if (!iso) return 'sem inventário'
  const n = daysAgo(iso)
  if (n <= 0) return 'hoje'
  if (n === 1) return 'ontem'
  return `há ${n} dias`
}
