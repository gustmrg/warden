import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { ExternalLinkIcon, RefreshCwIcon, SearchIcon, XCircleIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Empty, ListCard, Mono, Muted, Note, PageHeader, Row, RowSide, RowTitle } from '@/components/page'
import { FilterSelect } from '@/components/filter-select'
import { SeverityTag, StatusTag, Tag } from '@/components/tags'
import { cancelSecurityScanApi, fetchSecurityFindingsApi, fetchSecurityScansApi } from '@/lib/api'
import { formatDateTime, relativeDay } from '@/lib/dates'
import { hasRole } from '@/lib/domain'
import {
  CATEGORY_LABEL,
  SCAN_SOURCE_LABEL,
  SCAN_STATUS_LABEL,
  SCAN_STATUS_TONE,
} from '@/lib/security-scans'
import { useSession } from '@/providers/session'
import type {
  SecurityFinding,
  SecurityFindingCategory,
  SecurityScanRun,
  Severity,
} from '@/types/domain'

const ALL = '__all__'

export function SecurityScansPage() {
  const { me, myProjects, securityScanTick, notifySecurityScanChange } = useSession()
  const [tab, setTab] = useState<'findings' | 'runs'>('findings')
  const [cancellingId, setCancellingId] = useState<string | null>(null)
  const [projectId, setProjectId] = useState<string>(ALL)
  const [category, setCategory] = useState<string>(ALL)
  const [severity, setSeverity] = useState<string>(ALL)
  const [status, setStatus] = useState<string>('open')
  const [search, setSearch] = useState('')

  const [findings, setFindings] = useState<SecurityFinding[]>([])
  const [scans, setScans] = useState<SecurityScanRun[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setError(null)
    try {
      const [fList, sList] = await Promise.all([
        fetchSecurityFindingsApi({
          projectId: projectId === ALL ? undefined : projectId,
          category: category === ALL ? undefined : (category as SecurityFindingCategory),
          severity: severity === ALL ? undefined : (severity as Severity),
          status: status as 'open' | 'resolved' | 'accepted' | 'not_applicable' | 'all',
          search: search.trim() || undefined,
        }),
        fetchSecurityScansApi({
          projectId: projectId === ALL ? undefined : projectId,
        }),
      ])
      setFindings(fList)
      setScans(sList)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load security scan data')
    } finally {
      setLoading(false)
    }
  }, [projectId, category, severity, status, search])

  useEffect(() => {
    void load()
  }, [load, securityScanTick])

  const projectOptions = useMemo<[string, string][]>(
    () => [
      [ALL, 'All projects'],
      ...myProjects.map((p): [string, string] => [p.id, p.name]),
    ],
    [myProjects],
  )

  const handleCancelScan = async (run: SecurityScanRun) => {
    setCancellingId(run.id)
    try {
      await cancelSecurityScanApi(run.id)
      toast.success('Security scan cancelled')
      notifySecurityScanChange()
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to cancel security scan')
    } finally {
      setCancellingId(null)
    }
  }

  return (
    <>
      <PageHeader
        title="Security scans"
        sub="Application posture audits, OWASP ZAP DAST scans, and SARIF findings across your projects."
        actions={
          <Button type="button" variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon data-icon="inline-start" className={loading ? 'animate-spin' : undefined} />
            Refresh
          </Button>
        }
      />

      {error && <Note tone="warn">{error}</Note>}

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <FilterSelect
          label="Project"
          value={projectId}
          onChange={setProjectId}
          options={projectOptions}
          className="w-48 max-sm:w-full"
        />
        {tab === 'findings' && (
          <>
            <FilterSelect
              label="Category"
              value={category}
              onChange={setCategory}
              options={[
                [ALL, 'All categories'],
                ['posture', 'Posture (HTTP/TLS)'],
                ['dast', 'DAST'],
                ['sast', 'SAST'],
                ['secret', 'Secret'],
                ['misconfig', 'Misconfig'],
              ]}
              className="w-44 max-sm:w-full"
            />
            <FilterSelect
              label="Severity"
              value={severity}
              onChange={setSeverity}
              options={[
                [ALL, 'All severities'],
                ['critical', 'Critical'],
                ['high', 'High'],
                ['medium', 'Medium'],
                ['low', 'Low'],
              ]}
              className="w-40 max-sm:w-full"
            />
            <FilterSelect
              label="Status"
              value={status}
              onChange={setStatus}
              options={[
                ['open', 'Open'],
                ['accepted', 'Accepted risk'],
                ['not_applicable', 'Not applicable'],
                ['resolved', 'Resolved'],
                ['all', 'All statuses'],
              ]}
              className="w-40 max-sm:w-full"
            />
            <div className="relative min-w-52 flex-1">
              <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by rule, title, URL, CWE..."
                className="pl-8"
              />
            </div>
          </>
        )}
      </div>

      <Tabs value={tab} onValueChange={(v) => setTab(v as 'findings' | 'runs')} className="gap-3.5">
        <TabsList variant="line" className="h-auto! w-full flex-wrap justify-start rounded-none border-b p-0">
          <TabsTrigger
            value="findings"
            className="mb-[-1px] flex-none rounded-none px-3 py-2 text-muted-foreground after:bottom-0! after:bg-primary data-active:font-semibold data-active:text-primary"
          >
            Security findings ({findings.length})
          </TabsTrigger>
          <TabsTrigger
            value="runs"
            className="mb-[-1px] flex-none rounded-none px-3 py-2 text-muted-foreground after:bottom-0! after:bg-primary data-active:font-semibold data-active:text-primary"
          >
            Scan runs ({scans.length})
          </TabsTrigger>
        </TabsList>

        <TabsContent value="findings">
          <ListCard>
            {loading ? (
              <Empty>
                <span className="inline-flex items-center gap-2">
                  <Spinner className="size-4" />
                  Loading security findings...
                </span>
              </Empty>
            ) : findings.length === 0 ? (
              <Empty>
                No security findings match your filters. Configure a target under <b>Project → Settings</b> or push a
                SARIF report from CI to populate this list.
              </Empty>
            ) : (
              findings.map((f) => (
                <Link
                  key={f.id}
                  to={`/security-scans/findings/${f.id}`}
                  className="block transition-colors hover:bg-hover"
                >
                  <Row>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <SeverityTag sev={f.severity} />
                    </div>
                    <div className="min-w-0 flex-1">
                      <RowTitle className="flex flex-wrap items-center gap-1.5">
                        <span className="truncate">{f.title}</span>
                        <Tag tone="muted">{CATEGORY_LABEL[f.category]}</Tag>
                        {f.cweId && <Tag tone="neutral">{f.cweId}</Tag>}
                        {f.status !== 'open' && <StatusTag status={f.status} />}
                      </RowTitle>
                      <Muted className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                        <Mono className="text-xs">{f.ruleId}</Mono>
                        {f.location && (
                          <span className="truncate">
                            · {f.method ? `${f.method} ` : ''}
                            <Mono className="text-xs">{f.location}</Mono>
                          </span>
                        )}
                      </Muted>
                    </div>
                    <RowSide>
                      <div className="font-medium text-foreground">{f.projectName}</div>
                      <div>
                        {f.toolName} · {relativeDay(f.lastSeenAt)}
                      </div>
                    </RowSide>
                  </Row>
                </Link>
              ))
            )}
          </ListCard>
        </TabsContent>

        <TabsContent value="runs">
          <ListCard>
            {loading ? (
              <Empty>
                <span className="inline-flex items-center gap-2">
                  <Spinner className="size-4" />
                  Loading scan runs...
                </span>
              </Empty>
            ) : scans.length === 0 ? (
              <Empty>No security scan runs recorded yet.</Empty>
            ) : (
              scans.map((run) => (
                <Row key={run.id}>
                  <div className="w-24 shrink-0">
                    <Tag tone={SCAN_STATUS_TONE[run.status]}>{SCAN_STATUS_LABEL[run.status]}</Tag>
                  </div>
                  <div className="min-w-0 flex-1">
                    <RowTitle className="flex flex-wrap items-center gap-1.5">
                      <span>{run.projectName}</span>
                      <Tag tone="neutral">{SCAN_SOURCE_LABEL[run.source]}</Tag>
                      {run.targetName && <Tag tone="muted">{run.targetName}</Tag>}
                    </RowTitle>
                    <Muted className="mt-0.5">
                      {run.summary ?? run.toolName}
                      {run.targetUrl && (
                        <>
                          {' '}
                          · <Mono className="text-xs">{run.targetUrl}</Mono>
                        </>
                      )}
                    </Muted>
                    {run.errorMessage && <div className="mt-1 text-xs text-danger-text">{run.errorMessage}</div>}
                    {run.logTail && (
                      <details className="mt-2">
                        <summary className="cursor-pointer text-xs font-medium text-primary hover:underline">
                          Show scan logs
                        </summary>
                        <pre className="mt-1.5 max-h-60 overflow-auto rounded-md border bg-code p-2.5 font-mono text-[11px] leading-relaxed">
                          {run.logTail}
                        </pre>
                      </details>
                    )}
                  </div>
                  <RowSide>
                    <div className="font-medium text-foreground">
                      {run.findingsTotal} total
                      {run.findingsNew > 0 && <span className="ml-1 text-sev-high-text">(+{run.findingsNew})</span>}
                      {run.findingsResolved > 0 && (
                        <span className="ml-1 text-ok-text">(-{run.findingsResolved})</span>
                      )}
                    </div>
                    <div>{formatDateTime(run.finishedAt ?? run.createdAt)}</div>
                    {(run.status === 'queued' || run.status === 'running') &&
                      (() => {
                        const proj = myProjects.find((p) => p.id === run.projectId)
                        return proj && hasRole(me, proj, 'maintainer') ? (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            className="mt-1 h-6 px-2 text-[11px]"
                            disabled={cancellingId === run.id}
                            onClick={() => void handleCancelScan(run)}
                          >
                            {cancellingId === run.id ? (
                              <Spinner data-icon="inline-start" />
                            ) : (
                              <XCircleIcon data-icon="inline-start" />
                            )}
                            Cancel
                          </Button>
                        ) : null
                      })()}
                    <Link
                      to={`/projects/${run.projectId}/security`}
                      className="mt-0.5 inline-flex items-center gap-1 text-xs text-primary hover:underline"
                    >
                      Project <ExternalLinkIcon className="size-3" />
                    </Link>
                  </RowSide>
                </Row>
              ))
            )}
          </ListCard>
        </TabsContent>
      </Tabs>
    </>
  )
}
