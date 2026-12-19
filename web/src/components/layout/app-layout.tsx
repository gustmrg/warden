import { useEffect, useRef, useState } from 'react'
import { Link, NavLink, Outlet, useLocation } from 'react-router'
import {
  BellIcon,
  BotIcon,
  ChartColumnIcon,
  DatabaseIcon,
  FolderIcon,
  KeyRoundIcon,
  ListOrderedIcon,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  ShieldAlertIcon,
  SparklesIcon,
  UsersIcon,
  type LucideIcon,
} from 'lucide-react'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { UserMenu } from '@/components/layout/user-menu'
import { WardenLogo } from '@/components/layout/warden-logo'
import { fetchAuthProvidersApi, fetchVersionApi } from '@/lib/api'
import { isAdmin, isMaintainerSomewhere } from '@/lib/domain'
import { useSession } from '@/providers/session'

const SIDEBAR_STORAGE_KEY = 'warden-sidebar-collapsed'

function readSidebarCollapsed(): boolean {
  try {
    return localStorage.getItem(SIDEBAR_STORAGE_KEY) === 'true'
  } catch {
    return false
  }
}

interface NavItem {
  to: string
  label: string
  icon: LucideIcon
  count?: number
  /** Rotas extras que também marcam o item como ativo. */
  alsoActiveOn?: string
}

export function AppLayout() {
  const { me, myFindings, activeRemediationCount, unseenActivityCount } = useSession()
  const { pathname } = useLocation()
  const scrollRef = useRef<HTMLDivElement>(null)
  const [devLogin, setDevLogin] = useState(false)
  const [version, setVersion] = useState<string>()
  const [collapsed, setCollapsed] = useState(readSidebarCollapsed)

  function toggleCollapsed() {
    const next = !collapsed
    setCollapsed(next)
    try {
      localStorage.setItem(SIDEBAR_STORAGE_KEY, String(next))
    } catch {
      // Storage can be unavailable (private mode); the toggle still works for this visit.
    }
  }

  useEffect(() => {
    fetchAuthProvidersApi()
      .then((res) => setDevLogin(res.dev))
      .catch(() => setDevLogin(false))
    fetchVersionApi()
      .then(setVersion)
      .catch(() => setVersion(undefined))
  }, [])

  useEffect(() => {
    scrollRef.current?.scrollTo(0, 0)
    window.scrollTo(0, 0)
  }, [pathname])

  const openCount = myFindings.filter(f => f.status === 'open').length

  const monitoring: NavItem[] = [
    { to: '/projects', label: 'Projects', icon: FolderIcon },
    { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ListOrderedIcon, count: openCount, alsoActiveOn: '/vulnerabilities' },
    { to: '/whats-new', label: "What's new", icon: SparklesIcon, count: unseenActivityCount },
    { to: '/security-scans', label: 'Security scans', icon: ShieldAlertIcon, alsoActiveOn: '/security-scans' },
    { to: '/agent-runs', label: 'Agent runs', icon: BotIcon, count: activeRemediationCount, alsoActiveOn: '/agent-runs' },
    ...(isMaintainerSomewhere(me) ? [{ to: '/reports', label: 'Reports', icon: ChartColumnIcon }] : []),
    { to: '/sources', label: 'Sources', icon: DatabaseIcon },
  ]
  const config: NavItem[] = [
    ...(isMaintainerSomewhere(me) ? [{ to: '/alerts', label: 'Alerts', icon: BellIcon }] : []),
    ...(isAdmin(me)
      ? [
          { to: '/members', label: 'Members', icon: UsersIcon },
          { to: '/integrations', label: 'Integrations', icon: KeyRoundIcon },
        ]
      : []),
  ]

  return (
    <div className="flex h-full overflow-hidden max-md:h-auto max-md:flex-col max-md:overflow-visible">
      <aside
        className={cn(
          'relative z-20 h-full w-62 shrink-0 border-r bg-surface max-md:h-auto max-md:w-full max-md:border-r-0 max-md:border-b',
          collapsed && 'md:w-14',
        )}
      >
        <div className={cn('flex h-full flex-col gap-2.5 px-3 pt-4 pb-3.5 max-md:h-auto max-md:p-3', collapsed && 'md:px-2')}>
          <div className={cn('flex items-center justify-between gap-2 px-1.5 pt-0.5 pb-1.5', collapsed && 'md:flex-col md:px-0')}>
            <Link to="/projects" aria-label="Warden" className="inline-flex items-center gap-2.5 text-base font-bold tracking-tight text-foreground">
              <WardenLogo className="size-7 shrink-0" />
              <span className={cn(collapsed && 'md:hidden')}>Warden</span>
            </Link>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              className="text-muted-foreground max-md:hidden"
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              onClick={toggleCollapsed}
            >
              {collapsed ? <PanelLeftOpenIcon /> : <PanelLeftCloseIcon />}
            </Button>
          </div>

          <nav className="flex flex-1 flex-col gap-0.5 overflow-y-auto max-md:flex-none max-md:flex-row max-md:overflow-x-auto">
            <NavSection title="Monitoring" items={monitoring} collapsed={collapsed} first />
            {config.length > 0 && <NavSection title="Configuration" items={config} collapsed={collapsed} />}
          </nav>

          <div className="mt-auto border-t pt-2.5">
            <UserMenu collapsed={collapsed} />
            {version && !collapsed && <AppVersion version={version} />}
          </div>
        </div>
      </aside>

      <div ref={scrollRef} className="h-full min-w-0 flex-1 overflow-y-auto max-md:h-auto max-md:overflow-visible">
        {devLogin && (
          <div className="border-b border-sev-med-border bg-sev-med-soft px-8 py-2 text-[12.5px] text-sev-med-text max-md:px-4">
            Dev login is enabled. Anyone who can reach this server can sign in with any invited email. Turn off{' '}
            <code className="font-mono">AUTH_DEV_LOGIN</code> before sharing it.
          </div>
        )}
        <main className="mx-auto max-w-400 px-8 pt-6 pb-12 max-md:p-4">
          <Outlet />
        </main>
      </div>
    </div>
  )
}

function NavSection({
  title,
  items,
  collapsed,
  first,
}: {
  title: string
  items: NavItem[]
  collapsed: boolean
  first?: boolean
}) {
  const { pathname } = useLocation()
  return (
    <>
      {collapsed ? (
        !first && <div className="mx-2 my-2 border-t max-md:hidden" />
      ) : (
        <div
          className={cn(
            'px-2.5 pb-1 text-[11px] font-semibold tracking-wider text-muted-foreground uppercase max-md:hidden',
            first ? 'pt-1' : 'pt-3',
          )}
        >
          {title}
        </div>
      )}
      {items.map(({ to, label, icon: Icon, count, alsoActiveOn }) => {
        // Resolved here instead of NavLink's className callback: Radix's asChild Slot merges className as a string.
        const active =
          pathname === to || pathname.startsWith(`${to}/`) || (alsoActiveOn !== undefined && pathname.startsWith(alsoActiveOn))
        const link = (
          <NavLink
            key={to}
            to={to}
            aria-label={collapsed ? label : undefined}
            className={cn(
              'group relative flex w-full items-center gap-2.25 rounded-md px-2.5 py-2 font-medium whitespace-nowrap text-muted-foreground transition-colors hover:bg-hover hover:text-foreground max-md:w-auto',
              collapsed && 'md:justify-center md:px-0',
              active && 'is-active bg-brand-soft font-semibold text-primary hover:bg-brand-soft hover:text-primary',
            )}
          >
            <Icon className="size-4 shrink-0" strokeWidth={1.8} />
            <span className={cn(collapsed && 'md:hidden')}>{label}</span>
            {count ? (
              <>
                <NavCount value={count} className={cn(collapsed && 'md:hidden')} />
                {collapsed && <span className="absolute top-1.5 right-2 size-1.5 rounded-full bg-primary max-md:hidden" />}
              </>
            ) : null}
          </NavLink>
        )
        if (!collapsed) return link
        return (
          <Tooltip key={to}>
            <TooltipTrigger asChild>{link}</TooltipTrigger>
            <TooltipContent side="right" sideOffset={8} className="max-md:hidden">
              {label}
              {count ? ` (${count})` : ''}
            </TooltipContent>
          </Tooltip>
        )
      })}
    </>
  )
}

function NavCount({ value, className }: { value: number; className?: string }) {
  return (
    <span
      className={cn(
        'ml-auto rounded-full bg-subtle px-1.75 py-px text-[11px] font-semibold text-text-secondary group-[.is-active]:bg-brand-border group-[.is-active]:text-primary',
        className,
      )}
    >
      {value}
    </span>
  )
}

function AppVersion({ version }: { version: string }) {
  const label = version === 'dev' ? 'Warden dev build' : `Warden v${version}`
  const className = 'mt-1.5 block px-1.5 font-mono text-[11px] text-muted-foreground max-md:hidden'
  if (version === 'dev') return <span className={className}>{label}</span>
  return (
    <a
      href={`https://github.com/gustmrg/warden/releases/tag/v${version}`}
      target="_blank"
      rel="noreferrer"
      className={cn(className, 'transition-colors hover:text-foreground')}
    >
      {label}
    </a>
  )
}
