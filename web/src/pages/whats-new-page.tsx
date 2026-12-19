import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useSearchParams } from 'react-router'
import {
  CircleCheckIcon,
  CirclePlusIcon,
  FlameIcon,
  PackageCheckIcon,
  RotateCcwIcon,
  SparklesIcon,
  TrendingUpIcon,
  type LucideIcon,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ALL, FilterSelect } from '@/components/filter-select'
import { EmptyState, ListCard, Mono, Muted, Note, PageHeader, Row, RowSide, SectionTitle } from '@/components/page'
import { KevTag, SeverityTag, StatusTag } from '@/components/tags'
import { fetchActivityApi, markActivitySeenApi } from '@/lib/api'
import { formatDate, formatDateTime, relativeTime } from '@/lib/dates'
import { cn } from '@/lib/utils'
import { useSession } from '@/providers/session'
import type { ActivityEvent, ActivityType } from '@/types/domain'

const PAGE_SIZE = 50

type Category = 'all' | 'new' | 'kev' | 'epss' | 'fix' | 'resolved'

const CATEGORY_TYPES: Record<Exclude<Category, 'all'>, ActivityType[]> = {
  new: ['opened', 'reopened', 'acceptance_expired'],
  kev: ['kev_added'],
  epss: ['epss_increased'],
  fix: ['fix_available'],
  resolved: ['resolved'],
}

const CATEGORY_OPTIONS: [Category, string][] = [
  ['all', 'All changes'],
  ['new', 'New findings'],
  ['kev', 'Added to CISA KEV'],
  ['epss', 'EPSS spikes'],
  ['fix', 'Fixes available'],
  ['resolved', 'Resolved'],
]

const TYPE_META: Record<ActivityType, { label: string; icon: LucideIcon; className: string }> = {
  opened: { label: 'New finding', icon: CirclePlusIcon, className: 'bg-info-soft text-info-text' },
  reopened: { label: 'Reopened', icon: RotateCcwIcon, className: 'bg-info-soft text-info-text' },
  acceptance_expired: { label: 'Accepted risk expired', icon: RotateCcwIcon, className: 'bg-warn-soft text-warn-text' },
  kev_added: { label: 'Added to CISA KEV', icon: FlameIcon, className: 'bg-kev-bg text-kev-fg' },
  epss_increased: { label: 'EPSS spike', icon: TrendingUpIcon, className: 'bg-warn-soft text-warn-text' },
  fix_available: { label: 'Fix available', icon: PackageCheckIcon, className: 'bg-ok-soft text-ok-text' },
  resolved: { label: 'Resolved', icon: CircleCheckIcon, className: 'bg-ok-soft text-ok-text' },
}

function dayLabel(iso: string): string {
  const d = new Date(iso)
  const today = new Date()
  const yesterday = new Date()
  yesterday.setDate(today.getDate() - 1)
  if (d.toDateString() === today.toDateString()) return 'Today'
  if (d.toDateString() === yesterday.toDateString()) return 'Yesterday'
  return formatDate(iso)
}

function groupByDay(events: ActivityEvent[]): [string, ActivityEvent[]][] {
  const groups: [string, ActivityEvent[]][] = []
  for (const ev of events) {
    const label = dayLabel(ev.createdAt)
    const last = groups[groups.length - 1]
    if (last && last[0] === label) last[1].push(ev)
    else groups.push([label, [ev]])
  }
  return groups
}

export function WhatsNewPage() {
  const { myProjects, activityTick, refreshUnseenActivity } = useSession()
  const [params, setParams] = useSearchParams()
  const [events, setEvents] = useState<ActivityEvent[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadingMore, setLoadingMore] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  // Captured from the first load so items stay highlighted after the visit is marked as seen.
  const [lastVisit, setLastVisit] = useState<{ at: string | null; captured: boolean }>({ at: null, captured: false })
  const pagesLoaded = useRef(1)

  const categoryParam = params.get('type')
  const category: Category = CATEGORY_OPTIONS.find(([c]) => c === categoryParam)?.[0] ?? 'all'
  const projectFilter = params.get('project') ?? ALL
  const filtered = category !== 'all' || projectFilter !== ALL

  const query = useMemo(
    () => ({
      types: category === 'all' ? undefined : CATEGORY_TYPES[category],
      projectId: projectFilter === ALL ? undefined : projectFilter,
      limit: PAGE_SIZE,
    }),
    [category, projectFilter],
  )

  const setParam = (key: 'type' | 'project', value: string, defaultVal: string) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (value === defaultVal) next.delete(key)
        else next.set(key, value)
        return next
      },
      { replace: true },
    )

  const markSeen = useCallback(
    async (newest: ActivityEvent | undefined) => {
      if (!newest) return
      try {
        await markActivitySeenApi(newest.createdAt)
      } catch {
        // the badge just stays until the next visit
      }
      void refreshUnseenActivity()
    },
    [refreshUnseenActivity],
  )

  // Reload the first page when filters change or the server reports new data. A user who
  // already paged further keeps their place; the sidebar badge still shows what is new.
  useEffect(() => {
    if (activityTick > 0 && pagesLoaded.current > 1) return
    let active = true
    setError(null)
    fetchActivityApi(query)
      .then((page) => {
        if (!active) return
        setEvents(page.events)
        setNextCursor(page.nextCursor)
        pagesLoaded.current = 1
        setLastVisit((prev) => (prev.captured ? prev : { at: page.seenAt, captured: true }))
        // Only the unfiltered feed proves the user saw the newest changes.
        if (!filtered) void markSeen(page.events[0])
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load activity')
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [query, filtered, activityTick, reloadKey, markSeen])

  const loadMore = async () => {
    if (!nextCursor) return
    setLoadingMore(true)
    try {
      const page = await fetchActivityApi({ ...query, cursor: nextCursor })
      setEvents((prev) => [...prev, ...page.events])
      setNextCursor(page.nextCursor)
      pagesLoaded.current += 1
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load activity')
    } finally {
      setLoadingMore(false)
    }
  }

  const isUnseen = (ev: ActivityEvent) => {
    if (!lastVisit.captured) return false
    if (!lastVisit.at) return Date.now() - new Date(ev.createdAt).getTime() < 7 * 24 * 60 * 60 * 1000
    return new Date(ev.createdAt) > new Date(lastVisit.at)
  }

  const projectOptions: [string, string][] = [
    [ALL, 'All projects'],
    ...[...myProjects].sort((a, b) => a.name.localeCompare(b.name)).map((p): [string, string] => [p.id, p.name]),
  ]

  return (
    <>
      <PageHeader
        title="What's new"
        sub="Changes to findings in your projects: new exposure, active exploitation, rising exploit probability, and fixes that just shipped."
      />

      <div className="mb-3.5 flex flex-wrap gap-2">
        <FilterSelect
          label="Change type"
          value={category}
          onChange={(v) => setParam('type', v, 'all')}
          options={CATEGORY_OPTIONS}
          className="w-48 max-md:w-full"
        />
        <FilterSelect
          label="Project"
          value={projectFilter}
          onChange={(v) => setParam('project', v, ALL)}
          options={projectOptions}
          className="w-56 max-md:w-full"
        />
      </div>

      {error && (
        <Note tone="warn">
          {error}{' '}
          <button
            type="button"
            className="cursor-pointer font-medium underline-offset-2 hover:underline"
            onClick={() => {
              setLoading(true)
              setReloadKey((n) => n + 1)
            }}
          >
            Try again
          </button>
        </Note>
      )}

      {loading ? (
        <ActivitySkeleton />
      ) : events.length === 0 && !error ? (
        <ListCard>
          {filtered ? (
            <EmptyState icon={<SparklesIcon />} title="No changes match these filters">
              Try another change type or project.
            </EmptyState>
          ) : (
            <EmptyState icon={<SparklesIcon />} title="No changes yet">
              Warden lists changes here as it re-evaluates your projects: new findings, CISA KEV additions, EPSS spikes, and fixes
              that become available.
            </EmptyState>
          )}
        </ListCard>
      ) : (
        <>
          {groupByDay(events).map(([label, dayEvents], idx) => (
            <section key={label}>
              <SectionTitle className={cn(idx === 0 && 'mt-0')}>{label}</SectionTitle>
              <ListCard>
                {dayEvents.map((ev) => (
                  <ActivityRow key={ev.id} event={ev} unseen={isUnseen(ev)} search={params.size ? `?${params.toString()}` : ''} />
                ))}
              </ListCard>
            </section>
          ))}
          {nextCursor && (
            <div className="mt-4 flex justify-center">
              <Button variant="outline" onClick={loadMore} disabled={loadingMore}>
                {loadingMore && <Spinner data-icon="inline-start" />}
                {loadingMore ? 'Loading...' : 'Load more'}
              </Button>
            </div>
          )}
        </>
      )}
    </>
  )
}

function ActivityRow({ event: ev, unseen, search }: { event: ActivityEvent; unseen: boolean; search: string }) {
  const meta = TYPE_META[ev.type]
  const Icon = meta.icon
  return (
    <Row to={`/vulnerabilities/${ev.finding.id}`} state={{ from: [{ label: "What's new", to: `/whats-new${search}` }] }} className="items-start">
      <div className={cn('mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-full [&_svg]:size-4', meta.className)}>
        <Icon strokeWidth={1.8} />
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          {unseen && <span className="size-2 shrink-0 rounded-full bg-primary" aria-label="New since your last visit" />}
          <span className="font-semibold">{meta.label}</span>
          <Mono className="text-muted-foreground">
            {ev.finding.packageName}@{ev.finding.packageVersion}
          </Mono>
        </div>
        <div className="mt-0.5 text-[13px] wrap-anywhere">
          <Mono>{ev.finding.canonicalId}</Mono>
          {ev.finding.title && ev.finding.title !== ev.finding.canonicalId && <> · {ev.finding.title}</>}
        </div>
        {ev.note && <Muted className="mt-0.5">{ev.note}</Muted>}
        <Tags>
          <SeverityTag sev={ev.finding.severity} />
          {ev.finding.inKev && <KevTag />}
          {ev.finding.status !== 'open' && <StatusTag status={ev.finding.status} />}
        </Tags>
      </div>
      <RowSide>
        <div className="font-medium text-foreground">{ev.project.name}</div>
        <time dateTime={ev.createdAt} title={formatDateTime(ev.createdAt)}>
          {relativeTime(ev.createdAt)}
        </time>
      </RowSide>
    </Row>
  )
}

function Tags({ children }: { children: ReactNode }) {
  return <div className="mt-1.5 flex flex-wrap items-center gap-1.5">{children}</div>
}

function ActivitySkeleton() {
  return (
    <ListCard aria-busy="true" aria-label="Loading activity">
      {Array.from({ length: 5 }, (_, i) => (
        <div key={i} className="flex items-start gap-3.5 px-4 py-3">
          <Skeleton className="size-8 rounded-full" />
          <div className="flex flex-1 flex-col gap-2">
            <Skeleton className="h-4 w-48" />
            <Skeleton className="h-3.5 w-72 max-w-full" />
          </div>
          <Skeleton className="h-4 w-20 max-md:hidden" />
        </div>
      ))}
    </ListCard>
  )
}
