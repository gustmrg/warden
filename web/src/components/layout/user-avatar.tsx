import { cn } from '@/lib/utils'
import type { Role } from '@/types/domain'

const ROLE_TONE: Record<Role, string> = {
  admin: 'bg-brand-soft text-primary border-brand-border',
  maintainer: 'bg-info-soft text-info-text border-info-border',
  reader: 'bg-subtle text-text-secondary border-border',
}

export function UserAvatar({ initials, role, small }: { initials: string; role: Role; small?: boolean }) {
  return (
    <span
      className={cn(
        'inline-flex shrink-0 items-center justify-center border font-bold',
        small ? 'size-7 rounded-[7px] text-[11px]' : 'size-8 rounded-lg text-xs',
        ROLE_TONE[role],
      )}
    >
      {initials}
    </span>
  )
}
