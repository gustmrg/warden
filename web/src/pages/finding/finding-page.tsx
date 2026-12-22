import { useState, type FormEvent } from 'react'
import { Link, Navigate, useLocation, useParams } from 'react-router'
import {
  BotIcon,
  CheckIcon,
  ChevronDownIcon,
  CopyIcon,
  ExternalLinkIcon,
  FileTextIcon,
  Link2Icon,
  SparklesIcon,
  TerminalIcon,
} from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { FindingRow } from '@/components/finding-row'
import {
  Breadcrumb,
  Chips,
  DetailItem,
  DetailList,
  LinkButton,
  ListCard,
  Mono,
  Note,
  PaddedCard,
  PageHeader,
  SectionTitle,
  type BreadcrumbItem,
} from '@/components/page'
import { Markdown } from '@/components/markdown'
import { ExternalTicketDialog } from '@/components/external-ticket-dialog'
import { RemediationAgentDialog } from '@/components/remediation-agent-dialog'
import { RemediationRunsPanel } from '@/components/remediation-runs-panel'
import { KevTag, SeverityTag, SlaTag, StatusTag, Tag } from '@/components/tags'
import { DecisionForm } from '@/pages/finding/decision-form'
import { daysUntil, formatDate } from '@/lib/dates'
import { STATUS_LABEL, getAdvisory, getGroup, getProject, getUser, hasRole, slaInfo } from '@/lib/domain'
import {
  buildFindingIssueMarkdown,
  buildFindingIssueTitle,
  buildFindingPrompt,
  buildLinearNewIssueUrl,
  buildRepoNewIssueUrl,
  buildUpgradeCommand,
  copyToClipboard,
  formatTicketLabel,
  hasFixVersion,
} from '@/lib/remediation'
import { cn } from '@/lib/utils'
import { useSession } from '@/providers/session'
import type { Advisory, Finding, Project } from '@/types/domain'

export function FindingPage() {
  const { id } = useParams()
  const location = useLocation()
  const { me, myFindings, loading, reopen, linkTicket } = useSession()
  const [deciding, setDeciding] = useState<'accepted' | 'na' | null>(null)
  const [copiedPrompt, setCopiedPrompt] = useState(false)
  const [agentDialogOpen, setAgentDialogOpen] = useState(false)

  if (loading) return null

  const f = myFindings.find((x) => x.id === id)
  if (!f) return <Navigate to="/vulnerabilities" replace />

  const a = getAdvisory(f.adv)
  const p = getProject(f.project)
  const isMaintainer = hasRole(me, p, 'maintainer')
  const editable = isMaintainer && f.status === 'open'
  const others = myFindings.filter((x) => x.adv === f.adv && x.id !== f.id)
  const stateFrom = (location.state as { from?: BreadcrumbItem[] } | null)?.from
  const fromItems: BreadcrumbItem[] = stateFrom?.length ? stateFrom : [{ label: 'Vulnerabilities', to: '/vulnerabilities' }]

  const upgradeCmd = buildUpgradeCommand({
    eco: f.eco ?? p.eco,
    pkg: f.pkg,
    fix: f.fix,
    direct: f.direct,
    dev: f.dev,
    manifest: f.manifest,
  })
  const issueTitle = buildFindingIssueTitle(f, p)
  const issueMarkdown = buildFindingIssueMarkdown(f, a, p)
  const linearUrl = buildLinearNewIssueUrl(issueTitle, issueMarkdown)
  const repoIssue = buildRepoNewIssueUrl(p.repoRef, issueTitle, issueMarkdown)

  const handleCopyPrompt = async () => {
    await copyToClipboard(buildFindingPrompt(f, a, p))
    setCopiedPrompt(true)
    toast.success(hasFixVersion(f.fix) ? 'Fix prompt copied for your coding agent' : 'Reachability analysis prompt copied')
    window.setTimeout(() => setCopiedPrompt(false), 2000)
  }

  const handleCopyCommand = async () => {
    if (!upgradeCmd) return
    await copyToClipboard(upgradeCmd)
    toast.success('Upgrade command copied')
  }

  const handleCopyIssueMarkdown = async () => {
    await copyToClipboard(`# ${issueTitle}\n\n${issueMarkdown}`)
    toast.success('Issue Markdown copied (ready for Jira / Linear / tracker)')
  }

  return (
    <>
      <Breadcrumb items={[...fromItems, { label: f.adv }]} />
      <PageHeader
        title={a.title}
        actions={
          !deciding && (
            <>
              {editable && (
                <Button size="lg" onClick={() => setAgentDialogOpen(true)}>
                  <BotIcon data-icon="inline-start" />
                  Fix with agent
                </Button>
              )}
              <div className="inline-flex items-center">
                <Button
                  size="lg"
                  variant={editable ? 'outline' : 'default'}
                  className="rounded-r-none"
                  onClick={handleCopyPrompt}
                >
                  {copiedPrompt ? <CheckIcon data-icon="inline-start" /> : <SparklesIcon data-icon="inline-start" />}
                  {copiedPrompt ? 'Copied!' : hasFixVersion(f.fix) ? 'Copy fix prompt' : 'Copy analysis prompt'}
                </Button>
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      size="lg"
                      variant={editable ? 'outline' : 'default'}
                      aria-label="More remediation actions"
                      className={cn(
                        'rounded-l-none px-2',
                        editable ? 'border-l-0' : 'border-l border-primary-foreground/20',
                      )}
                    >
                      <ChevronDownIcon className="size-4" />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-60">
                    {editable && (
                      <DropdownMenuItem onSelect={() => setAgentDialogOpen(true)}>
                        <BotIcon />
                        Fix with coding agent (PR)
                      </DropdownMenuItem>
                    )}
                    <DropdownMenuItem onSelect={() => void handleCopyPrompt()}>
                      <SparklesIcon />
                      {hasFixVersion(f.fix) ? 'Copy agent fix prompt' : 'Copy reachability prompt'}
                    </DropdownMenuItem>
                    {upgradeCmd && (
                      <DropdownMenuItem onSelect={() => void handleCopyCommand()}>
                        <TerminalIcon />
                        Copy upgrade command
                      </DropdownMenuItem>
                    )}
                    <DropdownMenuSeparator />
                    <DropdownMenuItem asChild>
                      <a href={linearUrl} target="_blank" rel="noreferrer">
                        <ExternalLinkIcon />
                        Create issue in Linear
                      </a>
                    </DropdownMenuItem>
                    {repoIssue && (
                      <DropdownMenuItem asChild>
                        <a href={repoIssue.url} target="_blank" rel="noreferrer">
                          <ExternalLinkIcon />
                          {repoIssue.label}
                        </a>
                      </DropdownMenuItem>
                    )}
                    <DropdownMenuItem onSelect={() => void handleCopyIssueMarkdown()}>
                      <FileTextIcon />
                      Copy issue Markdown (Jira / tracker)
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </div>
              {editable && (
                <>
                  <Button variant="outline" size="lg" onClick={() => setDeciding('accepted')}>
                    Accept risk
                  </Button>
                  <Button variant="outline" size="lg" onClick={() => setDeciding('na')}>
                    Not applicable
                  </Button>
                </>
              )}
            </>
          )
        }
      >
        <Chips className="mt-2 mb-4">
          <SeverityTag sev={a.sev} />
          <KevTag advisory={a} />
          <SlaTag finding={f} />
          {f.dev ? <Tag tone="muted">devDependency</Tag> : <Tag>Production</Tag>}
          <StatusTag status={f.status} />
        </Chips>
      </PageHeader>

      <PaddedCard>
        <FindingDetails
          finding={f}
          advisory={a}
          project={p}
          canLinkTicket={isMaintainer}
          linearUrl={linearUrl}
          repoIssue={repoIssue}
          onCopyIssueMarkdown={handleCopyIssueMarkdown}
          onSaveTicket={(url) => linkTicket(f.id, url)}
        />
      </PaddedCard>

      {deciding ? (
        <DecisionForm key={deciding} finding={f} status={deciding} onDone={() => setDeciding(null)} />
      ) : (
        <DecisionSummary finding={f} project={p} canReopen={isMaintainer} onReopen={() => reopen(f.id)} />
      )}

      <RemediationRunsPanel filter={{ findingId: f.id }} canManage={isMaintainer} />

      <SectionTitle>Audit trail</SectionTitle>
      <PaddedCard>
        <div className="flex flex-col gap-2.5">
          {f.events.map((ev, i) => (
            <div key={i} className="flex items-start gap-2.5 text-[13px]">
              <span className={cn('mt-1.5 size-2 shrink-0 rounded-full', i === 0 ? 'bg-border-strong' : 'bg-primary')} />
              <div>
                <b>{formatDate(ev.date)}</b> — {ev.text}
              </div>
            </div>
          ))}
        </div>
      </PaddedCard>

      {others.length > 0 && (
        <>
          <SectionTitle>Other projects affected by this advisory</SectionTitle>
          <ListCard>
            {others.map((x) => (
              <FindingRow key={x.id} finding={x} showProject showOpenStatus from={fromItems} />
            ))}
          </ListCard>
        </>
      )}

      <RemediationAgentDialog
        target={
          agentDialogOpen
            ? {
                project: p,
                scopeType: 'finding',
                findingId: f.id,
                packageName: f.pkg,
                version: f.ver,
                targetFix: f.fix,
                advisoryLabel: f.adv,
              }
            : null
        }
        onClose={() => setAgentDialogOpen(false)}
      />
    </>
  )
}

function FindingDetails({
  finding: f,
  advisory: a,
  project: p,
  canLinkTicket,
  linearUrl,
  repoIssue,
  onCopyIssueMarkdown,
  onSaveTicket,
}: {
  finding: Finding
  advisory: Advisory
  project: Project
  canLinkTicket: boolean
  linearUrl: string
  repoIssue: { label: string; url: string } | null
  onCopyIssueMarkdown: () => Promise<void>
  onSaveTicket: (url: string | null) => Promise<void>
}) {
  const sla = slaInfo(f)
  const upgradeCmd = buildUpgradeCommand({
    eco: f.eco ?? p.eco,
    pkg: f.pkg,
    fix: f.fix,
    direct: f.direct,
    dev: f.dev,
    manifest: f.manifest,
  })

  return (
    <DetailList>
      <DetailItem label="Package">
        <Mono>{f.pkg}</Mono>
        {f.eco && <span className="ml-1.5 text-[12px] text-muted-foreground">({f.eco})</span>}
      </DetailItem>
      <DetailItem label="Installed version">
        <Mono>{f.ver}</Mono>
      </DetailItem>
      <DetailItem label="Fixed version">
        <div className="flex flex-wrap items-center gap-2">
          <Mono className="font-bold">{f.fix}</Mono>
          {upgradeCmd && (
            <button
              type="button"
              onClick={async () => {
                await copyToClipboard(upgradeCmd)
                toast.success('Upgrade command copied')
              }}
              className="inline-flex items-center gap-1 rounded border bg-subtle px-2 py-0.5 font-mono text-[11.5px] text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground"
              title="Click to copy upgrade command"
            >
              <span>{upgradeCmd}</span>
              <CopyIcon className="size-3 shrink-0" />
            </button>
          )}
        </div>
      </DetailItem>
      <DetailItem label="Dependency">
        {f.direct ? (
          'Direct'
        ) : (
          <>
            Transitive — introduced by <Mono>{f.via}</Mono>
          </>
        )}
      </DetailItem>
      <DetailItem label="Manifest">
        <Mono>{f.manifest}</Mono>
      </DetailItem>
      <DetailItem label="Project">
        <Link to={`/projects/${p.id}`} className="text-primary hover:underline">
          {p.name}
        </Link>{' '}
        · {getGroup(p.group).name}
      </DetailItem>
      <DetailItem label="SLA due date">
        {sla ? (
          <>
            {formatDate(sla.due)} ({sla.days} days from detection
            {sla.overdue ? (
              <>
                {' — '}
                <span className="font-semibold text-danger-text">overdue by {Math.abs(sla.left)} days</span>
              </>
            ) : (
              ` — ${sla.left} days remaining`
            )}
            )
          </>
        ) : (
          'No mandatory SLA (low / dev)'
        )}
      </DetailItem>
      <DetailItem label="External ticket">
        <ExternalTicketField
          ticket={f.ticket}
          initialQuery={f.pkg}
          canEdit={canLinkTicket}
          linearUrl={linearUrl}
          repoIssue={repoIssue}
          onCopyIssueMarkdown={onCopyIssueMarkdown}
          onSave={onSaveTicket}
        />
      </DetailItem>
      <DetailItem label="Evidence">
        Present in inventory for commit <Mono>{p.commit}</Mono>, received on {formatDate(p.inventory)}
      </DetailItem>
      <DetailItem label="Canonical advisory">
        {a.sourceUrl ? (
          <a href={a.sourceUrl} target="_blank" rel="noreferrer" className="text-primary hover:underline">
            {f.adv}
          </a>
        ) : (
          f.adv
        )}
        {a.aliases.length > 0 && <span className="text-[12.5px] text-muted-foreground"> (aliases: {a.aliases.join(', ')})</span>} · published on{' '}
        {formatDate(a.published)} · source OSV.dev
      </DetailItem>
      <DetailItem label="CVSS / EPSS / KEV">
        CVSS {a.cvss ? a.cvss.toFixed(1) : 'N/A'} · EPSS {(a.epss * 100).toFixed(1)}% (30d) · {a.kev ? <b>In CISA KEV</b> : 'Not in KEV'}
      </DetailItem>
      <DetailItem label="Description">
        <Markdown content={a.text} />
      </DetailItem>
    </DetailList>
  )
}

function ExternalTicketField({
  ticket,
  initialQuery,
  canEdit,
  linearUrl,
  repoIssue,
  onCopyIssueMarkdown,
  onSave,
}: {
  ticket: string | null
  initialQuery: string
  canEdit: boolean
  linearUrl: string
  repoIssue: { label: string; url: string } | null
  onCopyIssueMarkdown: () => Promise<void>
  onSave: (url: string | null) => Promise<void>
}) {
  const [editing, setEditing] = useState(false)
  const [searchOpen, setSearchOpen] = useState(false)
  const [value, setValue] = useState(ticket ?? '')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const openEditor = () => {
    setValue(ticket ?? '')
    setError(null)
    setEditing(true)
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    const trimmed = value.trim()
    if (trimmed && !/^https?:\/\/\S+/i.test(trimmed)) {
      setError('Enter a valid http:// or https:// URL.')
      return
    }
    setSaving(true)
    setError(null)
    try {
      await onSave(trimmed || null)
      setEditing(false)
    } catch {
      // toast já exibido por linkTicket
    } finally {
      setSaving(false)
    }
  }

  const handleUnlink = async () => {
    setSaving(true)
    try {
      await onSave(null)
      setEditing(false)
    } catch {
      // toast já exibido por linkTicket
    } finally {
      setSaving(false)
    }
  }

  if (editing) {
    return (
      <form onSubmit={handleSubmit} className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            type="url"
            autoFocus
            value={value}
            onChange={(e) => {
              setValue(e.target.value)
              if (error) setError(null)
            }}
            placeholder="https://linear.app/team/issue/WAR-12 or Jira / GitHub URL"
            aria-invalid={!!error}
            className="min-w-64 flex-1"
            disabled={saving}
          />
          <Button type="submit" size="sm" disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            Save
          </Button>
          <Button type="button" variant="outline" size="sm" disabled={saving} onClick={() => setEditing(false)}>
            Cancel
          </Button>
          {ticket && (
            <Button type="button" variant="ghost" size="sm" disabled={saving} onClick={handleUnlink} className="text-danger-text">
              Unlink
            </Button>
          )}
        </div>
        {error && <p className="text-[11.5px] text-danger-text">{error}</p>}
      </form>
    )
  }

  if (ticket) {
    return (
      <>
        <div className="flex flex-wrap items-center gap-2">
          <a
            href={ticket}
            target="_blank"
            rel="noreferrer"
            title={ticket}
            className="inline-flex items-center gap-1 font-mono text-[12.5px] font-medium text-primary hover:underline"
          >
            <Link2Icon className="size-3.5" />
            {formatTicketLabel(ticket)}
            <ExternalLinkIcon className="size-3" />
          </a>
          {canEdit && (
            <>
              <span className="text-muted-foreground">·</span>
              <LinkButton onClick={() => setSearchOpen(true)}>Search Jira / Linear</LinkButton>
              <span className="text-muted-foreground">·</span>
              <LinkButton onClick={openEditor}>Edit URL</LinkButton>
              <span className="text-muted-foreground">·</span>
              <LinkButton onClick={handleUnlink} disabled={saving} className="text-muted-foreground hover:text-danger-text">
                Unlink
              </LinkButton>
            </>
          )}
        </div>
        <ExternalTicketDialog
          open={searchOpen}
          title="Link Jira or Linear ticket"
          initialQuery={initialQuery}
          onClose={() => setSearchOpen(false)}
          onSelect={(issue) => onSave(issue.url)}
        />
      </>
    )
  }

  return (
    <>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        {canEdit ? (
          <>
            <LinkButton onClick={() => setSearchOpen(true)}>Search Jira / Linear</LinkButton>
            <span className="text-muted-foreground">·</span>
            <LinkButton onClick={openEditor}>Paste URL</LinkButton>
          </>
        ) : (
          <span className="text-muted-foreground">Not linked</span>
        )}
        <span className="text-muted-foreground">·</span>
        <a href={linearUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-primary hover:underline">
          Create in Linear
          <ExternalLinkIcon className="size-3" />
        </a>
        {repoIssue && (
          <>
            <span className="text-muted-foreground">·</span>
            <a href={repoIssue.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-primary hover:underline">
              {repoIssue.label}
              <ExternalLinkIcon className="size-3" />
            </a>
          </>
        )}
        <span className="text-muted-foreground">·</span>
        <LinkButton onClick={() => void onCopyIssueMarkdown()}>Copy Markdown</LinkButton>
      </div>
      <ExternalTicketDialog
        open={searchOpen}
        title="Link Jira or Linear ticket"
        initialQuery={initialQuery}
        onClose={() => setSearchOpen(false)}
        onSelect={(issue) => onSave(issue.url)}
      />
    </>
  )
}

interface DecisionSummaryProps {
  finding: Finding
  project: Project
  canReopen: boolean
  onReopen: () => Promise<void>
}

function DecisionSummary({ finding: f, project: p, canReopen, onReopen }: DecisionSummaryProps) {
  const [reopening, setReopening] = useState(false)

  const handleReopen = async () => {
    setReopening(true)
    try {
      await onReopen()
    } finally {
      setReopening(false)
    }
  }

  if (f.why && f.by) {
    const left = f.expires ? daysUntil(f.expires) : null
    return (
      <Note tone={left !== null && left <= 7 ? 'warn' : 'info'} className="mt-3.5">
        <b>{STATUS_LABEL[f.status]}</b> by {getUser(f.by).name}
        {f.expires && left !== null && (
          <>
            {' · expires on '}
            <b>{formatDate(f.expires)}</b> ({left >= 0 ? `in ${left} days` : 'expired'})
          </>
        )}
        <br />
        {f.why}
        {canReopen && (
          <div className="mt-2.5">
            <Button variant="outline" size="lg" onClick={handleReopen} disabled={reopening}>
              {reopening && <Spinner data-icon="inline-start" />}
              {reopening ? 'Reopening...' : 'Reopen'}
            </Button>
          </div>
        )}
      </Note>
    )
  }
  if (f.status === 'resolved' && f.resolved) {
    return (
      <Note tone="ok" className="mt-3.5">
        Resolved on {formatDate(f.resolved)}: the inventory for commit <Mono>{p.commit}</Mono> no longer contains the affected version.
      </Note>
    )
  }
  return null
}
