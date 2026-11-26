import type { ReactNode } from 'react'
import { ChevronLeftIcon, ChevronRightIcon, ChevronsLeftIcon, ChevronsRightIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { FilterSelect } from '@/components/filter-select'

const DEFAULT_PAGE_SIZES = [10, 25, 50, 100]

function buildPageTokens(current: number, total: number): Array<number | 'ellipsis'> {
  if (total <= 7) {
    return Array.from({ length: total }, (_, i) => i + 1)
  }
  const pages = new Set<number>([1, total, current - 1, current, current + 1])
  if (current <= 3) {
    pages.add(2)
    pages.add(3)
    pages.add(4)
  }
  if (current >= total - 2) {
    pages.add(total - 1)
    pages.add(total - 2)
    pages.add(total - 3)
  }
  const sorted = Array.from(pages)
    .filter((p) => p >= 1 && p <= total)
    .sort((a, b) => a - b)

  const out: Array<number | 'ellipsis'> = []
  for (let i = 0; i < sorted.length; i++) {
    if (i > 0 && sorted[i] - sorted[i - 1] > 1) {
      out.push('ellipsis')
    }
    out.push(sorted[i])
  }
  return out
}

export function TablePagination({
  page,
  totalPages,
  pageSize,
  totalItems,
  startIdx,
  endIdx,
  itemLabel,
  pageSizes = DEFAULT_PAGE_SIZES,
  onPageChange,
  onPageSizeChange,
}: {
  page: number
  totalPages: number
  pageSize: number
  totalItems: number
  startIdx: number
  endIdx: number
  itemLabel: ReactNode
  pageSizes?: number[]
  onPageChange: (nextPage: number) => void
  onPageSizeChange: (nextSize: number) => void
}) {
  if (totalItems <= 0) return null

  const tokens = buildPageTokens(page, totalPages)
  const atFirst = page <= 1
  const atLast = page >= totalPages

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t bg-subtle/40 px-4 py-2.5 text-xs text-muted-foreground">
      <div className="tabular-nums">
        Showing{' '}
        <span className="font-medium text-foreground">
          {startIdx + 1}–{endIdx}
        </span>{' '}
        of <span className="font-medium text-foreground">{totalItems}</span> {itemLabel}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <FilterSelect
          label="Items per page"
          value={String(pageSize)}
          onChange={(v) => onPageSizeChange(Number.parseInt(v, 10))}
          options={pageSizes.map((n) => [String(n), String(n)] as [string, string])}
        />

        <nav aria-label="Pagination" className="flex items-center gap-1">
          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            disabled={atFirst}
            aria-label="First page"
            title="First page"
            onClick={() => onPageChange(1)}
          >
            <ChevronsLeftIcon className="size-3.5" />
          </Button>
          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            disabled={atFirst}
            aria-label="Previous page"
            title="Previous page"
            onClick={() => onPageChange(page - 1)}
          >
            <ChevronLeftIcon className="size-3.5" />
          </Button>

          <div className="hidden items-center gap-1 sm:flex">
            {tokens.map((tok, idx) =>
              tok === 'ellipsis' ? (
                <span key={`e-${idx}`} className="px-1.5 text-muted-foreground select-none" aria-hidden="true">
                  …
                </span>
              ) : (
                <Button
                  key={tok}
                  type="button"
                  variant={tok === page ? 'default' : 'outline'}
                  size="sm"
                  aria-label={`Page ${tok}`}
                  aria-current={tok === page ? 'page' : undefined}
                  onClick={() => onPageChange(tok)}
                  className="min-w-7 px-2 tabular-nums"
                >
                  {tok}
                </Button>
              ),
            )}
          </div>

          <span className="px-1.5 tabular-nums sm:hidden">
            {page} / {totalPages}
          </span>

          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            disabled={atLast}
            aria-label="Next page"
            title="Next page"
            onClick={() => onPageChange(page + 1)}
          >
            <ChevronRightIcon className="size-3.5" />
          </Button>
          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            disabled={atLast}
            aria-label="Last page"
            title="Last page"
            onClick={() => onPageChange(totalPages)}
          >
            <ChevronsRightIcon className="size-3.5" />
          </Button>
        </nav>
      </div>
    </div>
  )
}
