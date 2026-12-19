import type { ReactNode } from 'react'
import { TabsList, TabsTrigger } from '@/components/ui/tabs'

/** Underlined page tabs; render inside `Tabs` and drive the value from the route. */
export function LineTabsList({ tabs }: { tabs: readonly { slug: string; label: ReactNode }[] }) {
  return (
    <TabsList variant="line" className="h-auto! w-full flex-wrap justify-start rounded-none border-b p-0">
      {tabs.map((t) => (
        <TabsTrigger
          key={t.slug}
          value={t.slug}
          className="mb-[-1px] flex-none rounded-none px-3 py-2 text-muted-foreground after:bottom-0! after:bg-primary data-active:font-semibold data-active:text-primary dark:data-active:text-primary"
        >
          {t.label}
        </TabsTrigger>
      ))}
    </TabsList>
  )
}
