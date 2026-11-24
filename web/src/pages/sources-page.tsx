import { useState } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { ListCard, Muted, PageHeader, Row, RowSide, RowTitle } from '@/components/page'
import { Tag } from '@/components/tags'
import { triggerSyncApi } from '@/lib/api'
import { useSession } from '@/providers/session'

export function SourcesPage() {
  const { sources, refresh } = useSession()
  const [syncing, setSyncing] = useState(false)

  const handleSync = async () => {
    setSyncing(true)
    try {
      const res = await triggerSyncApi()
      await refresh()
      toast.success(`Sources synced (${res.syncedProjects} project(s) re-evaluated)`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to sync sources')
    } finally {
      setSyncing(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Sources"
        sub="Vulnerability sources are platform-managed. This page shows live sync status."
        actions={
          <Button size="lg" onClick={handleSync} disabled={syncing}>
            {syncing && <Spinner data-icon="inline-start" />}
            {syncing ? 'Syncing...' : 'Re-evaluate now'}
          </Button>
        }
      />
      <ListCard>
        {sources.map((s) => (
          <Row key={s.name}>
            <div className="min-w-0 flex-1">
              <RowTitle>{s.name}</RowTitle>
              <Muted>{s.role}</Muted>
            </div>
            <RowSide>
              <Tag tone={s.synced ? 'ok' : 'muted'}>{s.synced ? 'Synced' : 'Pending'}</Tag>
              <div>{s.sync}</div>
              <div>{s.info}</div>
            </RowSide>
          </Row>
        ))}
      </ListCard>
    </>
  )
}
