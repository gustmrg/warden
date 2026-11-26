const DAY_MS = 864e5

export const TODAY_ISO = new Date().toISOString().slice(0, 10)

const toDateOnly = (iso: string) => iso.slice(0, 10)
const toDate = (iso: string) => new Date(`${toDateOnly(iso)}T09:00:00`)

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = toDate(iso)
  if (Number.isNaN(d.getTime())) return toDateOnly(iso)
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return 'Never'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return formatDate(iso)
  return d.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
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
  if (!iso) return 'no inventory'
  const n = daysAgo(iso)
  if (n <= 0) return 'today'
  if (n === 1) return 'yesterday'
  return `${n} days ago`
}

export function relativeTime(iso: string | null | undefined): string {
  if (!iso) return 'Never'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return relativeDay(iso)
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000)
  if (diffSec < 60) return 'Just now'
  const diffMin = Math.floor(diffSec / 60)
  if (diffMin < 60) return `${diffMin}m ago`
  const diffHr = Math.floor(diffMin / 60)
  if (diffHr < 24) return `${diffHr}h ago`
  const diffDay = Math.floor(diffHr / 24)
  if (diffDay === 1) return 'Yesterday'
  return `${diffDay}d ago`
}
