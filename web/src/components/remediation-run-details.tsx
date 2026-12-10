import { Spinner } from '@/components/ui/spinner'
import { Tag } from '@/components/tags'
import { STATUS_META, isInProgress } from '@/lib/remediation-runs'
import type { RemediationStatus } from '@/types/domain'

export function RemediationRunStatusTag({ status }: { status: RemediationStatus }) {
  const meta = STATUS_META[status]
  return (
    <Tag tone={meta.tone} className="inline-flex items-center gap-1">
      {isInProgress(status) && <Spinner className="size-3" />}
      {meta.label}
    </Tag>
  )
}
