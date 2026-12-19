import { Fragment, type ComponentProps, type ReactNode } from 'react'
import { Link } from 'react-router'
import { ArrowLeftIcon, ChevronRightIcon } from 'lucide-react'
import { cn } from '@/lib/utils'
import { Card } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'

export function PageHeader({ title, sub, actions, children }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; children?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-start gap-3">
      <div className="min-w-0 flex-1">
        <h1 className="mb-1 text-[22px] font-bold tracking-tight">{title}</h1>
        {sub && <p className="mb-4.5 text-[13.5px] text-muted-foreground">{sub}</p>}
        {children}
      </div>
      {actions && <div className="ml-auto flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

export interface BreadcrumbItem {
  label: ReactNode
  to?: string
}

export function Breadcrumb({ items }: { items: BreadcrumbItem[] }) {
  const parent = [...items].reverse().find((item) => item.to)
  return (
    <nav aria-label="Breadcrumb" className="mb-2.5 flex flex-wrap items-center gap-1.5 text-[12.5px] text-muted-foreground">
      {parent?.to && (
        <Link
          to={parent.to}
          aria-label="Back"
          className="-ml-1 inline-flex size-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-hover hover:text-foreground"
        >
          <ArrowLeftIcon className="size-3.5" />
        </Link>
      )}
      {items.map((item, idx) => {
        const isLast = idx === items.length - 1
        return (
          <Fragment key={idx}>
            {idx > 0 && <ChevronRightIcon className="size-3.5 shrink-0 text-muted-foreground/60" />}
            {item.to && !isLast ? (
              <Link to={item.to} className="text-primary hover:underline">
                {item.label}
              </Link>
            ) : (
              <span className={isLast ? 'font-medium text-foreground' : undefined}>{item.label}</span>
            )}
          </Fragment>
        )
      })}
    </nav>
  )
}

export function SectionTitle({ className, ...props }: ComponentProps<'h2'>) {
  return <h2 className={cn('mt-5.5 mb-2 text-sm font-semibold', className)} {...props} />
}

export function Section({
  title,
  description,
  actions,
  className,
  children,
}: {
  title: ReactNode
  description?: ReactNode
  actions?: ReactNode
  className?: string
  children: ReactNode
}) {
  return (
    <section className={cn('mt-5.5', className)}>
      <div className="mb-2 flex flex-wrap items-end gap-x-3 gap-y-1.5">
        <div className="min-w-0 flex-1">
          <h2 className="text-sm font-semibold">{title}</h2>
          {description && <p className="mt-0.5 text-xs text-muted-foreground">{description}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </section>
  )
}

/** Top row of a tab: a one-line description or summary on the left and the tab's primary action on the right. */
export function TabToolbar({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <div className="mb-3.5 flex flex-wrap items-center gap-x-3 gap-y-2">
      <div className="min-w-0 flex-1 text-[13px] text-muted-foreground">{children}</div>
      {action}
    </div>
  )
}

export function Stats({ children }: { children: ReactNode }) {
  return <div className="mb-4 grid grid-cols-[repeat(auto-fit,minmax(150px,1fr))] gap-2.5">{children}</div>
}

const STAT_TONES = {
  default: {
    card: 'bg-card',
    icon: 'bg-subtle text-muted-foreground',
    hover: 'hover:border-primary/40',
    active: 'border-primary ring-2 ring-primary/25',
  },
  info: {
    card: 'border-info-border bg-info-soft [&_b]:text-info-text',
    icon: 'bg-info-text/10 text-info-text',
    hover: 'hover:border-info-text/50',
    active: 'border-info-text ring-2 ring-info-text/20',
  },
  danger: {
    card: 'border-danger-border bg-danger-soft [&_b]:text-danger-text',
    icon: 'bg-danger-text/10 text-danger-text',
    hover: 'hover:border-danger-text/50',
    active: 'border-danger-text ring-2 ring-danger-text/20',
  },
  warn: {
    card: 'border-warn-border bg-warn-soft [&_b]:text-warn-text',
    icon: 'bg-warn-text/10 text-warn-text',
    hover: 'hover:border-warn-text/50',
    active: 'border-warn-text ring-2 ring-warn-text/20',
  },
  ok: {
    card: 'border-ok-border bg-ok-soft [&_b]:text-ok-text',
    icon: 'bg-ok-text/10 text-ok-text',
    hover: 'hover:border-ok-text/50',
    active: 'border-ok-text ring-2 ring-ok-text/20',
  },
}

export function Stat({
  value,
  label,
  icon,
  tone = 'default',
  active = false,
  onClick,
}: {
  value: ReactNode
  label: ReactNode
  icon?: ReactNode
  tone?: keyof typeof STAT_TONES
  active?: boolean
  onClick?: () => void
}) {
  const classes = cn(
    'flex items-start gap-3 rounded-lg border px-3.5 py-3 shadow-xs',
    STAT_TONES[tone].card,
    onClick && [
      'w-full cursor-pointer text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring',
      STAT_TONES[tone].hover,
    ],
    active && STAT_TONES[tone].active,
  )
  const content = (
    <>
      <div className="min-w-0 flex-1">
        <b className="mb-0.5 block text-2xl leading-tight font-bold tracking-tight tabular-nums">{value}</b>
        <span className="text-xs text-muted-foreground">{label}</span>
      </div>
      {icon && (
        <div className={cn('flex size-8 shrink-0 items-center justify-center rounded-md [&_svg]:size-4', STAT_TONES[tone].icon)}>
          {icon}
        </div>
      )}
    </>
  )
  if (onClick) {
    return (
      <button type="button" aria-pressed={active} onClick={onClick} className={classes}>
        {content}
      </button>
    )
  }
  return <div className={classes}>{content}</div>
}

const NOTE_TONES = {
  info: 'border-l-primary bg-info-soft',
  warn: 'border-l-warn-text bg-warn-soft',
  ok: 'border-l-ok-text bg-ok-soft',
}

export function Note({ tone = 'info', className, ...props }: ComponentProps<'div'> & { tone?: keyof typeof NOTE_TONES }) {
  return <div className={cn('mb-3.5 rounded-r-md border-l-3 px-3.5 py-2.75 text-[13px]', NOTE_TONES[tone], className)} {...props} />
}

/** Card de lista: linhas encostadas umas nas outras, separadas por borda. */
export function ListCard({ className, ...props }: ComponentProps<typeof Card>) {
  return <Card className={cn('gap-0 divide-y py-0', className)} {...props} />
}

export function PaddedCard({ className, ...props }: ComponentProps<typeof Card>) {
  return <Card className={cn('block px-4.5 py-4', className)} {...props} />
}

/** Linha de lista. Com `to`, a linha inteira vira um link. */
export function Row({ to, state, className, children }: { to?: string; state?: unknown; className?: string; children: ReactNode }) {
  const classes = cn(
    'flex items-center gap-3.5 px-4 py-3 text-foreground transition-colors max-md:flex-wrap',
    to && 'hover:bg-hover focus-visible:bg-hover focus-visible:outline-none',
    className,
  )
  return to ? (
    <Link to={to} state={state} className={classes}>
      {children}
    </Link>
  ) : (
    <div className={classes}>{children}</div>
  )
}

export function RowSide({ className, ...props }: ComponentProps<'div'>) {
  return (
    <div
      className={cn(
        'flex shrink-0 flex-col items-end gap-1 text-right text-xs text-muted-foreground max-md:w-full max-md:items-start max-md:text-left',
        className,
      )}
      {...props}
    />
  )
}

export function RowTitle({ className, ...props }: ComponentProps<'div'>) {
  return <div className={cn('font-semibold wrap-anywhere', className)} {...props} />
}

export function Muted({ className, ...props }: ComponentProps<'div'>) {
  return <div className={cn('text-[12.5px] text-muted-foreground wrap-anywhere', className)} {...props} />
}

export function Mono({ className, ...props }: ComponentProps<'span'>) {
  return <span className={cn('font-mono text-[12.5px]', className)} {...props} />
}

/** Loading placeholder for a `ListCard`, shaped like rows with an optional leading icon or avatar. */
export function SkeletonRows({ count = 3, leading = false }: { count?: number; leading?: boolean }) {
  return (
    <ListCard>
      {Array.from({ length: count }, (_, i) => (
        <Row key={i}>
          {leading && <Skeleton className="size-8 shrink-0 rounded-md" />}
          <div className="grid flex-1 gap-1.5">
            <Skeleton className="h-4 w-40" />
            <Skeleton className="h-3 w-64 max-w-full" />
          </div>
        </Row>
      ))}
    </ListCard>
  )
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="px-5 py-8.5 text-center text-muted-foreground">{children}</div>
}

export function EmptyState({ icon, title, children, action }: { icon: ReactNode; title: ReactNode; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center px-6 py-11 text-center">
      <div className="mb-3.5 flex size-11 items-center justify-center rounded-full bg-brand-soft text-primary [&_svg]:size-5">{icon}</div>
      <h2 className="mb-1 text-[15px] font-semibold">{title}</h2>
      {children && <div className="max-w-xl text-[13px] text-muted-foreground">{children}</div>}
      {action && <div className="mt-4.5">{action}</div>}
    </div>
  )
}

export function Chips({ className, ...props }: ComponentProps<'div'>) {
  return <div className={cn('flex flex-wrap items-center gap-1.25', className)} {...props} />
}

/** Lista de definição (rótulo à esquerda, valor à direita) usada nos detalhes. */
export function DetailList({ children }: { children: ReactNode }) {
  return <dl className="m-0 grid grid-cols-[170px_1fr] gap-x-3.5 gap-y-2.5 max-md:grid-cols-1 max-md:gap-y-1">{children}</dl>
}

export function DetailItem({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="contents">
      <dt className="text-[13px] text-muted-foreground">{label}</dt>
      <dd className="m-0 text-[13.5px] wrap-anywhere max-md:mb-2">{children}</dd>
    </div>
  )
}

export function Field({ label, htmlFor, children, className }: { label: ReactNode; htmlFor?: string; children: ReactNode; className?: string }) {
  return (
    <div className={cn('mb-3.5', className)}>
      <label htmlFor={htmlFor} className="mb-1.25 block text-xs font-medium text-muted-foreground">
        {label}
      </label>
      {children}
    </div>
  )
}

/** Ação com aparência de link (não navega). */
export function LinkButton({ className, ...props }: ComponentProps<'button'>) {
  return <button type="button" className={cn('text-primary hover:underline', className)} {...props} />
}
