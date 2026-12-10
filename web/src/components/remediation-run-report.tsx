import { Markdown } from '@/components/markdown'
import { Mono } from '@/components/page'
import { Tag, type TagTone } from '@/components/tags'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { RemediationRunReport } from '@/types/domain'

function packageStatusMeta(status: string): { label: string; tone: TagTone } {
  switch (status) {
    case 'fixed':
      return { label: 'Fixed', tone: 'ok' }
    case 'not_fixed':
      return { label: 'Not fixed', tone: 'warn' }
    case 'not_applicable':
      return { label: 'Not applicable', tone: 'muted' }
    default:
      return { label: status || 'Unknown', tone: 'neutral' }
  }
}

function checkResultMeta(result: string): { label: string; tone: TagTone } {
  switch (result) {
    case 'passed':
      return { label: 'Passed', tone: 'ok' }
    case 'failed':
      return { label: 'Failed', tone: 'danger' }
    case 'skipped':
      return { label: 'Skipped', tone: 'muted' }
    default:
      return { label: result || 'Unknown', tone: 'neutral' }
  }
}

export function RemediationRunReportView({
  report,
  fallbackSummary,
}: {
  report?: RemediationRunReport | null
  fallbackSummary?: string | null
}) {
  const summaryText = report?.summary?.trim() || fallbackSummary?.trim() || ''
  const packages = report?.packages ?? []
  const files = report?.files ?? []
  const checks = report?.checks ?? []
  const followUps = report?.followUps ?? []
  const approach = report?.approach?.trim() || ''
  const trivyNote = report?.trivyNote?.trim() || ''

  return (
    <div className="space-y-5 px-5 py-4 text-[13px]">
      {summaryText && (
        <section className="space-y-1.5">
          <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">Summary</h3>
          <Markdown content={summaryText} />
        </section>
      )}

      {packages.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">Packages</h3>
          <div className="overflow-x-auto rounded-lg border">
            <Table className="text-xs">
              <TableHeader className="bg-subtle">
                <TableRow className="hover:bg-transparent">
                  <TableHead className="h-auto px-3 py-2 text-[11px] uppercase">Package</TableHead>
                  <TableHead className="h-auto px-3 py-2 text-[11px] uppercase">Version</TableHead>
                  <TableHead className="h-auto px-3 py-2 text-[11px] uppercase">Status</TableHead>
                  <TableHead className="h-auto px-3 py-2 text-[11px] uppercase">Note</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {packages.map((pkg, idx) => {
                  const meta = packageStatusMeta(pkg.status)
                  return (
                    <TableRow key={`${pkg.name}-${idx}`}>
                      <TableCell className="px-3 py-2 font-mono font-medium text-foreground">{pkg.name}</TableCell>
                      <TableCell className="px-3 py-2 font-mono whitespace-nowrap text-muted-foreground">
                        {pkg.from || '—'} → {pkg.to ? <span className="text-foreground">{pkg.to}</span> : '—'}
                      </TableCell>
                      <TableCell className="px-3 py-2 whitespace-nowrap">
                        <Tag tone={meta.tone}>{meta.label}</Tag>
                      </TableCell>
                      <TableCell className="px-3 py-2 whitespace-normal text-muted-foreground">{pkg.note || '—'}</TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>
        </section>
      )}

      {approach && (
        <section className="space-y-1.5">
          <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">Walkthrough</h3>
          <Markdown content={approach} />
        </section>
      )}

      {files.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">Changed files</h3>
          <div className="overflow-x-auto rounded-lg border">
            <Table className="text-xs">
              <TableHeader className="bg-subtle">
                <TableRow className="hover:bg-transparent">
                  <TableHead className="h-auto px-3 py-2 text-[11px] uppercase">File</TableHead>
                  <TableHead className="h-auto w-px px-3 py-2 text-[11px] uppercase">Diff</TableHead>
                  <TableHead className="h-auto px-3 py-2 text-[11px] uppercase">Summary</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {files.map((f, idx) => (
                  <TableRow key={`${f.path}-${idx}`}>
                    <TableCell className="px-3 py-2 font-mono text-foreground">{f.path}</TableCell>
                    <TableCell className="px-3 py-2 font-mono whitespace-nowrap tabular-nums">
                      {f.binary ? (
                        <span className="text-muted-foreground">binary</span>
                      ) : f.added || f.deleted ? (
                        <span>
                          <span className="text-ok-text">+{f.added ?? 0}</span>{' '}
                          <span className="text-danger-text">−{f.deleted ?? 0}</span>
                        </span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell className="px-3 py-2 whitespace-normal text-muted-foreground">{f.summary || '—'}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </section>
      )}

      {(trivyNote || checks.length > 0) && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">Verification</h3>
          <div className="overflow-x-auto rounded-lg border">
            <Table className="text-xs">
              <TableHeader className="bg-subtle">
                <TableRow className="hover:bg-transparent">
                  <TableHead className="h-auto px-3 py-2 text-[11px] uppercase">Check</TableHead>
                  <TableHead className="h-auto w-px px-3 py-2 text-[11px] uppercase">Result</TableHead>
                  <TableHead className="h-auto px-3 py-2 text-[11px] uppercase">Details</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {trivyNote && (
                  <TableRow>
                    <TableCell className="px-3 py-2 font-medium text-foreground">Trivy lockfile scan</TableCell>
                    <TableCell className="px-3 py-2 whitespace-nowrap">
                      <Tag tone="ok">Verified</Tag>
                    </TableCell>
                    <TableCell className="px-3 py-2 whitespace-normal text-muted-foreground">
                      {trivyNote.replace(/^Trivy lockfile scan:\s*/i, '')}
                    </TableCell>
                  </TableRow>
                )}
                {checks.map((c, idx) => {
                  const meta = checkResultMeta(c.result)
                  return (
                    <TableRow key={`${c.command}-${idx}`}>
                      <TableCell className="px-3 py-2">
                        <Mono className="text-[11.5px] text-foreground">{c.command}</Mono>
                      </TableCell>
                      <TableCell className="px-3 py-2 whitespace-nowrap">
                        <Tag tone={meta.tone}>{meta.label}</Tag>
                      </TableCell>
                      <TableCell className="px-3 py-2 whitespace-normal text-muted-foreground">{c.details || '—'}</TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>
        </section>
      )}

      {followUps.length > 0 && (
        <section className="space-y-1.5">
          <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">Follow-ups</h3>
          <ul className="list-disc space-y-1 pl-5 text-muted-foreground">
            {followUps.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
        </section>
      )}
    </div>
  )
}
