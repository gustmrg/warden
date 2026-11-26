import { Card } from '@/components/ui/card'
import { cn } from '@/lib/utils'
import type { ReportTrendWeek } from '@/types/domain'

const weekLabel = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' })

const SERIES = [
  { key: 'opened', label: 'New', swatch: 'bg-chart-1' },
  { key: 'resolved', label: 'Resolved', swatch: 'bg-chart-2' },
] as const

export function RemediationTrend({ trend }: { trend: ReportTrendWeek[] }) {
  const totals = { opened: 0, resolved: 0 }
  for (const w of trend) {
    totals.opened += w.opened
    totals.resolved += w.resolved
  }
  const max = Math.max(1, ...trend.flatMap((w) => [w.opened, w.resolved]))

  return (
    <Card className="gap-0 px-4.5 py-4">
      <div className="mb-3 flex flex-wrap items-baseline gap-x-4 gap-y-1">
        <div className="min-w-0 flex-1">
          <h2 className="text-sm font-semibold">New vs resolved findings</h2>
          <p className="text-[12.5px] text-muted-foreground">Per week, last {trend.length} weeks</p>
        </div>
        <ul className="flex gap-4 text-[12.5px] text-muted-foreground">
          {SERIES.map((s) => (
            <li key={s.key} className="flex items-center gap-1.5">
              <span className={cn('size-2.5 rounded-[3px]', s.swatch)} aria-hidden />
              {s.label} <b className="font-semibold text-foreground tabular-nums">{totals[s.key]}</b>
            </li>
          ))}
        </ul>
      </div>

      {totals.opened + totals.resolved === 0 ? (
        <p className="py-10 text-center text-[13px] text-muted-foreground">No findings were opened or resolved in this period.</p>
      ) : (
        <>
          <div className="relative h-36" aria-hidden>
            <div className="absolute inset-x-0 top-0 border-t border-dashed" />
            <div className="absolute inset-x-0 top-1/2 border-t border-dashed" />
            <span className="absolute top-0 right-0 -translate-y-full pb-0.5 text-[10.5px] text-muted-foreground tabular-nums">{max}</span>
            <div className="absolute inset-0 flex items-end gap-1 border-b border-border-strong">
              {trend.map((w, i) => (
                <WeekColumn key={w.weekStart} week={w} max={max} align={i < 2 ? 'start' : i >= trend.length - 2 ? 'end' : 'center'} />
              ))}
            </div>
          </div>
          <div className="mt-1.5 flex gap-1 text-[10.5px] text-muted-foreground" aria-hidden>
            {trend.map((w, i) => (
              <span key={w.weekStart} className={cn('flex-1 text-center whitespace-nowrap', i % 4 !== 0 && 'max-sm:invisible')}>
                {i % 2 === 0 ? weekLabel.format(new Date(w.weekStart)) : ''}
              </span>
            ))}
          </div>
          <table className="sr-only">
            <caption>New and resolved findings per week</caption>
            <thead>
              <tr>
                <th>Week of</th>
                <th>New</th>
                <th>Resolved</th>
              </tr>
            </thead>
            <tbody>
              {trend.map((w) => (
                <tr key={w.weekStart}>
                  <td>{weekLabel.format(new Date(w.weekStart))}</td>
                  <td>{w.opened}</td>
                  <td>{w.resolved}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </Card>
  )
}

function WeekColumn({ week, max, align }: { week: ReportTrendWeek; max: number; align: 'start' | 'center' | 'end' }) {
  return (
    <div className="group relative flex h-full flex-1 items-end justify-center gap-0.5 rounded-t-sm px-0.5 hover:bg-hover">
      {SERIES.map((s) => {
        const value = week[s.key]
        return (
          <div
            key={s.key}
            className={cn('w-full max-w-3.5 rounded-t-[4px]', s.swatch)}
            style={{ height: value ? `max(2px, ${(value / max) * 100}%)` : 0 }}
          />
        )
      })}
      <div
        className={cn(
          'pointer-events-none absolute bottom-full z-10 mb-1.5 hidden w-max rounded-md border bg-popover px-2.5 py-1.5 text-[12px] shadow-md group-hover:block',
          align === 'start' && 'left-0',
          align === 'center' && 'left-1/2 -translate-x-1/2',
          align === 'end' && 'right-0',
        )}
      >
        <div className="mb-0.5 font-semibold">Week of {weekLabel.format(new Date(week.weekStart))}</div>
        {SERIES.map((s) => (
          <div key={s.key} className="flex items-center gap-1.5 text-muted-foreground">
            <span className={cn('size-2 rounded-[2px]', s.swatch)} />
            {s.label}
            <b className="ml-auto pl-3 font-semibold text-foreground tabular-nums">{week[s.key]}</b>
          </div>
        ))}
      </div>
    </div>
  )
}
