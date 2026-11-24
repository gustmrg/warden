import { useState } from 'react'
import { CheckIcon, ChevronDownIcon, SparklesIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { FindingRow } from '@/components/finding-row'
import { Empty, ListCard, SectionTitle } from '@/components/page'
import { byPriority, getAdvisory } from '@/lib/domain'
import { buildProjectBatchPrompt, copyToClipboard, groupFindingsByPackage } from '@/lib/remediation'
import { useSession } from '@/providers/session'
import type { Project } from '@/types/domain'

export function VulnerabilitiesTab({ project }: { project: Project }) {
  const { findings } = useSession()
  const [copied, setCopied] = useState(false)
  const list = findings.filter((f) => f.project === project.id).sort(byPriority)
  const open = list.filter((f) => f.status === 'open')
  const closed = list.filter((f) => f.status !== 'open')
  const from = [
    { label: 'Projects', to: '/projects' },
    { label: project.name, to: `/projects/${project.id}/vulnerabilities` },
  ]

  const priorityCount = open.filter((f) => {
    if (f.dev) return false
    const a = getAdvisory(f.adv)
    return a.kev || a.sev === 'critical' || a.sev === 'high'
  }).length
  const packageCount = groupFindingsByPackage(open).length

  const handleCopyBatch = async (scope: 'priority' | 'all') => {
    const res = buildProjectBatchPrompt(project, open, scope)
    await copyToClipboard(res.prompt)
    setCopied(true)
    toast.success(`Batch fix prompt copied (${res.packageCount} ${res.packageCount === 1 ? 'package' : 'packages'}, ${res.findingCount} ${res.findingCount === 1 ? 'finding' : 'findings'})`)
    window.setTimeout(() => setCopied(false), 2000)
  }

  return (
    <>
      {open.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="text-[12.5px] text-muted-foreground">
            <span className="font-medium text-foreground">{open.length}</span> open{' '}
            {open.length === 1 ? 'vulnerability' : 'vulnerabilities'} across{' '}
            <span className="font-medium text-foreground">{packageCount}</span>{' '}
            {packageCount === 1 ? 'package' : 'packages'}
          </div>
          <div className="inline-flex items-center">
            <Button size="sm" variant="outline" className="rounded-r-none" onClick={() => void handleCopyBatch('priority')}>
              {copied ? <CheckIcon data-icon="inline-start" /> : <SparklesIcon data-icon="inline-start" />}
              {copied
                ? 'Copied!'
                : priorityCount > 0
                  ? `Copy priority fix prompt (${priorityCount})`
                  : `Copy fix prompt (${open.length})`}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button size="sm" variant="outline" aria-label="More batch prompt options" className="rounded-l-none border-l-0 px-2">
                  <ChevronDownIcon className="size-3.5" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-60">
                {priorityCount > 0 && (
                  <DropdownMenuItem onSelect={() => void handleCopyBatch('priority')}>
                    <SparklesIcon />
                    Priority prod (KEV / Critical / High)
                  </DropdownMenuItem>
                )}
                <DropdownMenuItem onSelect={() => void handleCopyBatch('all')}>
                  <SparklesIcon />
                  All open vulnerabilities ({open.length})
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>
      )}
      <ListCard>
        {open.length ? open.map((f) => <FindingRow key={f.id} finding={f} from={from} />) : <Empty>No open vulnerabilities.</Empty>}
      </ListCard>
      {closed.length > 0 && (
        <>
          <SectionTitle>Closed or triaged</SectionTitle>
          <ListCard>
            {closed.map((f) => (
              <FindingRow key={f.id} finding={f} showOpenStatus from={from} />
            ))}
          </ListCard>
        </>
      )}
    </>
  )
}
