import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link, NavLink, Outlet, useLocation } from 'react-router'
import {
  BellIcon,
  BotIcon,
  ChartColumnIcon,
  DatabaseIcon,
  FolderIcon,
  KeyRoundIcon,
  ListOrderedIcon,
  ShieldAlertIcon,
  UsersIcon,
  type LucideIcon,
} from 'lucide-react'
import { cn } from '@/lib/utils'
import { UserMenu } from '@/components/layout/user-menu'
import { WardenLogo } from '@/components/layout/warden-logo'
import { fetchAuthProvidersApi, fetchVersionApi } from '@/lib/api'
import { isAdmin, isMaintainerSomewhere } from '@/lib/domain'
import { useSession } from '@/providers/session'

interface NavItem {
  to: string
  label: string
  icon: LucideIcon
  badge?: ReactNode
  /** Rotas extras que também marcam o item como ativo. */
  alsoActiveOn?: string
}

export function AppLayout() {
  const { me, myFindings, activeRemediationCount } = useSession()
  const { pathname } = useLocation()
  const scrollRef = useRef<HTMLDivElement>(null)
  const [devLogin, setDevLogin] = useState(false)
  const [version, setVersion] = useState<string>()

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
    { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ListOrderedIcon, badge: openCount ? <NavCount value={openCount} /> : null, alsoActiveOn: '/vulnerabilities' },
    { to: '/security-scans', label: 'Security scans', icon: ShieldAlertIcon, alsoActiveOn: '/security-scans' },
    { to: '/agent-runs', label: 'Agent runs', icon: BotIcon, badge: activeRemediationCount ? <NavCount value={activeRemediationCount} /> : null, alsoActiveOn: '/agent-runs' },
    ...(isMaintainerSomewhere(me) ? [{ to: '/reports', label: 'Reports', icon: ChartColumnIcon }] : []),
  ]
  const config: NavItem[] = [
    ...(isMaintainerSomewhere(me) ? [{ to: '/alerts', label: 'Alerts', icon: BellIcon }] : []),
    ...(isAdmin(me)
      ? [
          { to: '/members', label: 'Members', icon: UsersIcon },
          { to: '/integrations', label: 'Integrations', icon: KeyRoundIcon },
        ]
      : []),
    { to: '/sources', label: 'Sources', icon: DatabaseIcon },
  ]

  return (
    <div className="flex h-full overflow-hidden max-md:h-auto max-md:flex-col max-md:overflow-visible">
      <aside className="relative z-20 h-full w-62 shrink-0 border-r bg-surface max-md:h-auto max-md:w-full max-md:border-r-0 max-md:border-b">
        <div className="flex h-full flex-col gap-2.5 px-3 pt-4 pb-3.5 max-md:h-auto max-md:p-3">
          <div className="px-1.5 pt-0.5 pb-1.5">
            <Link to="/projects" className="inline-flex items-center gap-2.5 text-base font-bold tracking-tight text-foreground">
              <WardenLogo className="size-7 shrink-0" />
              <span>Warden</span>
            </Link>
          </div>

          <nav className="flex flex-1 flex-col gap-0.5 overflow-y-auto max-md:flex-none max-md:flex-row max-md:overflow-x-auto">
            <NavSection title="Monitoring" items={monitoring} first />
            <NavSection title="Configuration" items={config} />
          </nav>

          <div className="mt-auto border-t pt-2.5">
            <UserMenu />
            {version && <AppVersion version={version} />}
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

function NavSection({ title, items, first }: { title: string; items: NavItem[]; first?: boolean }) {
  const { pathname } = useLocation()
  return (
    <>
      <div
        className={cn(
          'px-2.5 pb-1 text-[11px] font-semibold tracking-wider text-muted-foreground uppercase max-md:hidden',
          first ? 'pt-1' : 'pt-3',
        )}
      >
        {title}
      </div>
      {items.map(({ to, label, icon: Icon, badge, alsoActiveOn }) => (
        <NavLink
          key={to}
          to={to}
          className={({ isActive }) =>
            cn(
              'group flex w-full items-center gap-2.25 rounded-md px-2.5 py-2 font-medium whitespace-nowrap text-muted-foreground transition-colors hover:bg-hover hover:text-foreground max-md:w-auto',
              (isActive || (alsoActiveOn && pathname.startsWith(alsoActiveOn))) && 'is-active bg-brand-soft font-semibold text-primary hover:bg-brand-soft hover:text-primary',
            )
          }
        >
          <Icon className="size-4 shrink-0" strokeWidth={1.8} />
          <span>{label}</span>
          {badge}
        </NavLink>
      ))}
    </>
  )
}

function NavCount({ value }: { value: number }) {
  return (
    <span className="ml-auto rounded-full bg-subtle px-1.75 py-px text-[11px] font-semibold text-text-secondary group-[.is-active]:bg-brand-border group-[.is-active]:text-primary">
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
