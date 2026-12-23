import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ExternalLinkIcon, Link2Icon, SearchIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { FilterSelect } from '@/components/filter-select'
import { Empty, Field, Mono, Muted, Note } from '@/components/page'
import { Tag, type TagTone } from '@/components/tags'
import {
  fetchIntegrationsApi,
  lookupIntegrationIssueApi,
  searchIntegrationIssuesApi,
} from '@/lib/api'
import { formatDateTime } from '@/lib/dates'
import type {
  ExternalIssue,
  ExternalIssueStatusCategory,
  IntegrationConnection,
} from '@/types/domain'

const STATUS_CATEGORY_TONE: Record<ExternalIssueStatusCategory, TagTone> = {
  backlog: 'muted',
  todo: 'neutral',
  in_progress: 'info',
  done: 'ok',
  canceled: 'muted',
  unknown: 'muted',
}

export function ExternalTicketDialog({
  open,
  title,
  initialQuery,
  onClose,
  onSelect,
}: {
  open: boolean
  title: string
  initialQuery?: string
  onClose: () => void
  onSelect: (issue: ExternalIssue) => Promise<void>
}) {
  const [connections, setConnections] = useState<IntegrationConnection[]>([])
  const [selectedId, setSelectedId] = useState<string>('')
  const [loadingConns, setLoadingConns] = useState(false)
  const [query, setQuery] = useState(initialQuery ?? '')
  const [searching, setSearching] = useState(false)
  const [linkingKey, setLinkingKey] = useState<string | null>(null)
  const [issues, setIssues] = useState<ExternalIssue[]>([])
  const [searchedOnce, setSearchedOnce] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // Only the latest search may update the dialog; opening, closing, or changing the connection makes older ones stale.
  const latestSearch = useRef(0)

  useEffect(() => {
    latestSearch.current++
    if (!open) return
    let active = true
    setSearching(false)
    setLoadingConns(true)
    setError(null)
    setIssues([])
    setSearchedOnce(false)
    setQuery(initialQuery ?? '')
    fetchIntegrationsApi()
      .then((res) => {
        if (!active) return
        const trackers = res.connections.filter(
          (c) => (c.provider === 'jira' || c.provider === 'linear') && c.status !== 'revoked',
        )
        setConnections(trackers)
        setSelectedId((prev) => (trackers.some((c) => c.id === prev) ? prev : (trackers[0]?.id ?? '')))
      })
      .catch((err) => {
        if (!active) return
        setError(err instanceof Error ? err.message : 'Failed to load Jira/Linear connections')
      })
      .finally(() => {
        if (active) setLoadingConns(false)
      })
    return () => {
      active = false
    }
  }, [open, initialQuery])

  const selected = connections.find((c) => c.id === selectedId) ?? null

  const runSearch = async (e?: FormEvent) => {
    e?.preventDefault()
    if (!selected) return
    const search = ++latestSearch.current
    setSearching(true)
    setError(null)
    try {
      const trimmed = query.trim()
      const found = /^https?:\/\//i.test(trimmed)
        ? [await lookupIntegrationIssueApi(selected.id, trimmed)]
        : (await searchIntegrationIssuesApi(selected.id, { q: trimmed || undefined, limit: 20 })).issues
      if (search !== latestSearch.current) return
      setIssues(found)
    } catch (err) {
      if (search !== latestSearch.current) return
      setIssues([])
      setError(err instanceof Error ? err.message : 'Failed to search issues')
    }
    setSearchedOnce(true)
    setSearching(false)
  }

  const handleSelect = async (issue: ExternalIssue) => {
    setLinkingKey(issue.key)
    try {
      await onSelect(issue)
      onClose()
    } catch {
      // linkTicket already showed the error; stay open so the user can retry.
    } finally {
      setLinkingKey(null)
    }
  }

  const connOptions: [string, string][] = connections.map((c) => [
    c.id,
    `${c.name} (${c.provider === 'jira' ? 'Jira Cloud' : 'Linear'})`,
  ])

  return (
    <Dialog open={open} onOpenChange={(next) => !next && linkingKey === null && onClose()}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            Search existing tickets in Jira Cloud or Linear by key (e.g. ASZ-42, SWE-421), URL, or title. Read-only:
            Warden will not create or modify external tickets.
          </DialogDescription>
        </DialogHeader>

        {loadingConns ? (
          <div className="flex items-center gap-2 py-6 text-[13px] text-muted-foreground">
            <Spinner />
            Loading configured Jira and Linear connections…
          </div>
        ) : connections.length === 0 ? (
          <Note tone="warn">
            No active Jira Cloud or Linear connections found. An administrator can add one under{' '}
            <b className="font-medium text-foreground">Integrations → Connections</b>.
          </Note>
        ) : (
          <div className="space-y-3.5">
            {connections.length > 1 && (
              <Field label="Tracker connection" htmlFor="tracker-conn-select">
                <FilterSelect
                  id="tracker-conn-select"
                  label="Tracker connection"
                  value={selectedId}
                  onChange={(v) => {
                    latestSearch.current++
                    setSearching(false)
                    setSelectedId(v)
                    setIssues([])
                    setError(null)
                    setSearchedOnce(false)
                  }}
                  options={connOptions}
                  className="w-full"
                />
              </Field>
            )}

            <form onSubmit={runSearch} className="flex items-center gap-2">
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Paste issue key (ASZ-42, SWE-421), URL, or search text…"
                className="flex-1"
                autoFocus
              />
              <Button type="submit" disabled={searching || !selected}>
                {searching ? <Spinner data-icon="inline-start" /> : <SearchIcon data-icon="inline-start" />}
                {searching ? 'Searching…' : 'Search'}
              </Button>
            </form>

            {error && (
              <div className="rounded-md border border-danger-border bg-danger-soft px-3 py-2 text-[12.5px] text-danger-text">
                {error}
              </div>
            )}

            <div className="max-h-72 space-y-2 overflow-y-auto pr-0.5">
              {issues.length > 0 ? (
                issues.map((issue) => (
                  <div
                    key={`${issue.connectionId}-${issue.key}`}
                    className="flex flex-wrap items-start justify-between gap-2.5 rounded-md border bg-surface p-3"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Mono className="font-semibold text-foreground">{issue.key}</Mono>
                        {issue.statusName && (
                          <Tag tone={STATUS_CATEGORY_TONE[issue.statusCategory]}>{issue.statusName}</Tag>
                        )}
                        {issue.containerKey && <Tag tone="muted">{issue.containerKey}</Tag>}
                        {issue.parentKey && <Tag tone="muted">Parent {issue.parentKey}</Tag>}
                      </div>
                      <div className="text-[13px] font-medium text-foreground">{issue.title}</div>
                      <Muted className="text-[11.5px]">
                        Assignee: {issue.assigneeName ?? 'Unassigned'}
                        {issue.remoteUpdatedAt ? ` · Updated ${formatDateTime(issue.remoteUpdatedAt)}` : ''}
                      </Muted>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <a
                        href={issue.url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex size-8 items-center justify-center rounded-md border text-muted-foreground hover:bg-hover hover:text-foreground"
                        title={`Open ${issue.key}`}
                      >
                        <ExternalLinkIcon className="size-3.5" />
                      </a>
                      <Button
                        size="sm"
                        disabled={linkingKey !== null}
                        onClick={() => void handleSelect(issue)}
                      >
                        {linkingKey === issue.key ? <Spinner data-icon="inline-start" /> : <Link2Icon data-icon="inline-start" />}
                        Link
                      </Button>
                    </div>
                  </div>
                ))
              ) : searchedOnce && !error ? (
                <Empty>No matching tickets found in {selected?.name}.</Empty>
              ) : (
                <Muted className="py-2 text-center text-[12px]">
                  Enter a ticket key, URL, or keyword and click Search to locate existing work.
                </Muted>
              )}
            </div>
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose} disabled={linkingKey !== null}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
