import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { PlayIcon, SettingsIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { Empty, ListCard, Mono, Muted, Note, Row, RowSide, RowTitle, SectionTitle } from '@/components/page'
import { SeverityTag, StatusTag, Tag } from '@/components/tags'
import {
  fetchProjectTargetsApi,
  fetchSecurityFindingsApi,
  fetchSecurityScansApi,
  scanProjectTargetApi,
} from '@/lib/api'
import { formatDateTime, relativeDay } from '@/lib/dates'
import { hasRole } from '@/lib/domain'
import {
  CATEGORY_LABEL,
  ENVIRONMENT_LABEL,
  SCAN_PROFILE_LABEL,
  SCAN_SOURCE_LABEL,
  SCAN_STATUS_LABEL,
  SCAN_STATUS_TONE,
} from '@/lib/security-scans'
import { useSession } from '@/providers/session'
import type { Project, ProjectTarget, SecurityFinding, SecurityScanRun } from '@/types/domain'

export function SecurityTab({ project }: { project: Project }) {
  const { me, securityScanTick, notifySecurityScanChange } = useSession()
  const [targets, setTargets] = useState<ProjectTarget[]>([])
  const [findings, setFindings] = useState<SecurityFinding[]>([])
  const [scans, setScans] = useState<SecurityScanRun[]>([])
  const [loading, setLoading] = useState(true)
  const [scanningId, setScanningId] = useState<string | null>(null)

  const canMaintain = hasRole(me, project, 'maintainer')

  const load = useCallback(async () => {
    try {
      const [t, f, s] = await Promise.all([
        fetchProjectTargetsApi(project.id),
        fetchSecurityFindingsApi({ projectId: project.id, status: 'all' }),
        fetchSecurityScansApi({ projectId: project.id }),
      ])
      setTargets(t)
      setFindings(f)
      setScans(s)
    } catch {
      // keep previous state
    } finally {
      setLoading(false)
    }
  }, [project.id])

  useEffect(() => {
    void load()
  }, [load, securityScanTick])

  const triggerScan = async (target: ProjectTarget) => {
    setScanningId(target.id)
    try {
      const res = await scanProjectTargetApi(project.id, target.id, target.scanProfile)
      if (res.scan.status === 'queued') {
        toast.success(`Queued ${SCAN_PROFILE_LABEL[target.scanProfile]} scan for ${target.name}`)
      } else {
        toast.success(`Scan completed for ${target.name}: ${res.scan.findingsTotal ?? 0} finding(s)`)
      }
      notifySecurityScanChange()
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to run scan')
    } finally {
      setScanningId(null)
    }
  }

  if (loading) {
    return (
      <ListCard>
        <Empty>
          <span className="inline-flex items-center gap-2">
            <Spinner className="size-4" />
            Loading security scans...
          </span>
        </Empty>
      </ListCard>
    )
  }

  if (targets.length === 0 && findings.length === 0 && scans.length === 0) {
    return (
      <Note>
        This project currently monitors dependencies only.{' '}
        {canMaintain ? (
          <>
            To enable passive HTTP/TLS posture audits or OWASP ZAP scans, add a target under{' '}
            <Link to={`/projects/${project.id}/settings`} className="font-medium underline hover:no-underline">
              Settings → Security targets
            </Link>
            , or push SARIF reports to <Mono>/api/v1/ingest/sarif</Mono> from CI.
          </>
        ) : (
          'A project maintainer can optionally configure web/API targets or push SARIF reports from CI.'
        )}
      </Note>
    )
  }

  return (
    <>
      <div className="mt-1 mb-2 flex flex-wrap items-center justify-between gap-2">
        <SectionTitle className="m-0">Configured targets ({targets.length})</SectionTitle>
        {canMaintain && (
          <Button asChild variant="outline" size="sm">
            <Link to={`/projects/${project.id}/settings`}>
              <SettingsIcon data-icon="inline-start" />
              Manage targets
            </Link>
          </Button>
        )}
      </div>

      <ListCard>
        {targets.length === 0 ? (
          <Empty>No web/API targets configured (findings below came from CI SARIF uploads).</Empty>
        ) : (
          targets.map((t) => (
            <Row key={t.id}>
              <div className="min-w-0 flex-1">
                <RowTitle className="flex flex-wrap items-center gap-1.5">
                  <span>{t.name}</span>
                  <Tag tone={t.environment === 'production' ? 'warn' : 'info'}>
                    {ENVIRONMENT_LABEL[t.environment]}
                  </Tag>
                  <Tag tone="neutral">{SCAN_PROFILE_LABEL[t.scanProfile]}</Tag>
                  <Tag tone={t.verifiedAt ? 'ok' : 'muted'}>{t.verifiedAt ? 'Verified' : 'Unverified'}</Tag>
                </RowTitle>
                <Muted className="mt-0.5">
                  <Mono className="text-xs break-all">{t.url}</Mono> · Last scan:{' '}
                  {t.lastScannedAt ? formatDateTime(t.lastScannedAt) : 'never'}
                </Muted>
              </div>
              {canMaintain && (
                <div className="shrink-0">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={!t.enabled || scanningId === t.id}
                    onClick={() => void triggerScan(t)}
                  >
                    {scanningId === t.id ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
                    Scan now
                  </Button>
                </div>
              )}
            </Row>
          ))
        )}
      </ListCard>

      <SectionTitle>Security findings ({findings.length})</SectionTitle>
      <ListCard>
        {findings.length === 0 ? (
          <Empty>No security findings reported for this project.</Empty>
        ) : (
          findings.map((f) => (
            <Link
              key={f.id}
              to={`/security-scans/findings/${f.id}`}
              className="block transition-colors hover:bg-hover"
            >
              <Row>
                <SeverityTag sev={f.severity} />
                <div className="min-w-0 flex-1">
                  <RowTitle className="flex flex-wrap items-center gap-1.5">
                    <span className="truncate">{f.title}</span>
                    <Tag tone="muted">{CATEGORY_LABEL[f.category]}</Tag>
                    {f.status !== 'open' && <StatusTag status={f.status} />}
                  </RowTitle>
                  <Muted className="mt-0.5">
                    <Mono className="text-xs">{f.ruleId}</Mono>
                    {f.location && (
                      <>
                        {' '}
                        · <Mono className="text-xs">{f.location}</Mono>
                      </>
                    )}
                  </Muted>
                </div>
                <RowSide>
                  <div>{f.toolName}</div>
                  <div>{relativeDay(f.lastSeenAt)}</div>
                </RowSide>
              </Row>
            </Link>
          ))
        )}
      </ListCard>

      <SectionTitle>Recent scan runs ({scans.length})</SectionTitle>
      <ListCard>
        {scans.length === 0 ? (
          <Empty>No scan runs yet.</Empty>
        ) : (
          scans.slice(0, 10).map((run) => (
            <Row key={run.id}>
              <div className="w-24 shrink-0">
                <Tag tone={SCAN_STATUS_TONE[run.status]}>{SCAN_STATUS_LABEL[run.status]}</Tag>
              </div>
              <div className="min-w-0 flex-1">
                <RowTitle className="flex flex-wrap items-center gap-1.5">
                  <span>{SCAN_SOURCE_LABEL[run.source]}</span>
                  {run.targetName && <Tag tone="muted">{run.targetName}</Tag>}
                </RowTitle>
                <Muted>{run.summary ?? run.toolName}</Muted>
                {run.errorMessage && <div className="mt-0.5 text-xs text-danger-text">{run.errorMessage}</div>}
              </div>
              <RowSide>
                <div>{run.findingsTotal} finding(s)</div>
                <div>{formatDateTime(run.finishedAt ?? run.createdAt)}</div>
              </RowSide>
            </Row>
          ))
        )}
      </ListCard>
    </>
  )
}
