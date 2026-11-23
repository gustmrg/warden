import { relativeDay } from '@/lib/dates'
import { isStale } from '@/lib/domain'
import type { Project } from '@/types/domain'

export function InventoryAge({ project }: { project: Project }) {
  const stale = isStale(project)
  return (
    <span className={stale ? 'font-semibold text-warn-text' : undefined}>
      {relativeDay(project.inventory)}
      {stale && ' ⚠'}
    </span>
  )
}
