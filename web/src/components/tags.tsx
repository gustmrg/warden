import type { ComponentProps, ReactNode } from 'react'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { SEVERITY_LABEL, STATUS_LABEL, slaInfo } from '@/lib/domain'
import { formatDate } from '@/lib/dates'
import type { Advisory, Finding, FindingStatus, Severity } from '@/types/domain'

const TONES = {
  neutral: 'bg-subtle text-text-secondary border-border',
  muted: 'bg-subtle text-muted-foreground border-border font-medium',
  critical: 'bg-sev-crit text-sev-crit-fg border-transparent',
  high: 'bg-sev-high-soft text-sev-high-text border-sev-high-border',
  medium: 'bg-sev-med-soft text-sev-med-text border-sev-med-border',
  low: 'bg-sev-low-soft text-sev-low-text border-sev-low-border',
  unknown: 'bg-subtle text-muted-foreground border-border font-medium',
  kev: 'bg-kev-bg text-kev-fg border-kev-border tracking-wide before:size-1.5 before:rounded-full before:bg-kev-dot',
  danger: 'bg-danger-soft text-danger-text border-danger-border',
  warn: 'bg-warn-soft text-warn-text border-warn-border',
  ok: 'bg-ok-soft text-ok-text border-ok-border',
  info: 'bg-info-soft text-info-text border-info-border',
} as const

export type TagTone = keyof typeof TONES

export function Tag({ tone = 'neutral', className, ...props }: ComponentProps<'span'> & { tone?: TagTone }) {
  return (
    <Badge
      className={cn('h-auto gap-1.25 px-2 py-0.5 text-[11px] leading-[1.45] font-semibold before:content-[""]', TONES[tone], tone !== 'kev' && 'before:hidden', className)}
      {...props}
    />
  )
}

/** `compact` remove a largura mínima usada nas listas, para contagens ("2 alta"). */
export function SeverityTag({ sev, compact, children }: { sev: Severity; compact?: boolean; children?: ReactNode }) {
  return (
    <Tag tone={sev} className={cn(!compact && 'min-w-16')}>
      {children ?? SEVERITY_LABEL[sev]}
    </Tag>
  )
}

export function KevTag({ advisory, children }: { advisory?: Advisory; children?: ReactNode }) {
  if (advisory && !advisory.kev) return null
  return (
    <Tag tone="kev" title="Exploração ativa confirmada (CISA KEV)">
      {children ?? 'KEV'}
    </Tag>
  )
}

const STATUS_TONE: Record<FindingStatus, TagTone> = {
  open: 'neutral',
  resolved: 'ok',
  accepted: 'info',
  na: 'muted',
  withdrawn: 'muted',
}

export function StatusTag({ status }: { status: FindingStatus }) {
  return <Tag tone={STATUS_TONE[status]}>{STATUS_LABEL[status]}</Tag>
}

export function SlaTag({ finding }: { finding: Finding }) {
  if (finding.status !== 'open') return null
  const sla = slaInfo(finding)
  if (!sla) return null
  if (sla.overdue) {
    return (
      <Tag tone="danger" title={`Prazo venceu em ${formatDate(sla.due)}`}>
        SLA vencido · {Math.abs(sla.left)}d
      </Tag>
    )
  }
  return (
    <Tag tone={sla.soon ? 'warn' : 'muted'} title={`Prazo em ${formatDate(sla.due)}`}>
      SLA: {sla.left}d
    </Tag>
  )
}

export function SoonTag({ className }: { className?: string }) {
  return (
    <span className={cn('rounded-full border bg-subtle px-1.5 py-px text-[10px] font-medium text-muted-foreground', className)}>
      futuro
    </span>
  )
}
