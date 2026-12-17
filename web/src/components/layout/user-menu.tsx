import { ChevronsUpDownIcon, LogOutIcon, MoonIcon, SettingsIcon, SunIcon } from 'lucide-react'
import { useNavigate } from 'react-router'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { UserAvatar } from '@/components/layout/user-avatar'
import { cn } from '@/lib/utils'
import { userScopeSummary } from '@/lib/domain'
import { useAuth, useSession } from '@/providers/session'
import { useTheme } from '@/providers/theme'

export function UserMenu({ collapsed = false }: { collapsed?: boolean }) {
  const { me } = useSession()
  const { logout } = useAuth()
  const { theme, toggleTheme } = useTheme()
  const navigate = useNavigate()
  const meta = userScopeSummary(me)

  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        aria-label={collapsed ? `Account menu for ${me.name}` : undefined}
        className={cn(
          'flex w-full items-center gap-2.5 rounded-md p-2 text-left transition-colors outline-none hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring aria-expanded:bg-hover',
          collapsed && 'md:justify-center md:px-0',
        )}
      >
        <UserAvatar initials={me.initials} role={meta.role} />
        <div className={cn('min-w-0 flex-1', collapsed && 'md:hidden')}>
          <div className="truncate text-[13px] font-semibold">{me.name}</div>
          <div className="truncate text-xs text-muted-foreground">{meta.short}</div>
        </div>
        <ChevronsUpDownIcon className={cn('size-4 shrink-0 text-muted-foreground', collapsed && 'md:hidden')} />
      </DropdownMenuTrigger>

      <DropdownMenuContent
        side={collapsed ? 'right' : 'top'}
        align={collapsed ? 'end' : 'start'}
        sideOffset={6}
        className="w-(--radix-dropdown-menu-trigger-width) min-w-56"
      >
        <DropdownMenuLabel className="font-normal">
          <div className="truncate text-[13px] font-semibold text-foreground">{me.name}</div>
          <div className="truncate text-xs text-muted-foreground">{me.email}</div>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => navigate('/settings')}>
          <SettingsIcon />
          Settings
        </DropdownMenuItem>
        {/* preventDefault keeps menu open to preview theme toggle */}
        <DropdownMenuItem
          onSelect={e => {
            e.preventDefault()
            toggleTheme()
          }}
        >
          {theme === 'dark' ? <SunIcon /> : <MoonIcon />}
          {theme === 'dark' ? 'Light theme' : 'Dark theme'}
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem
          onSelect={async () => {
            await logout()
            navigate('/login', { replace: true })
          }}
        >
          <LogOutIcon />
          Sign out
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
