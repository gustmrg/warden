import { useState } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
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
      toast.success(`Fontes sincronizadas (${res.syncedProjects} projeto(s) reavaliados)`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Erro ao sincronizar fontes')
    } finally {
      setSyncing(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Fontes"
        sub="As fontes são fixas e mantidas pela plataforma. Esta página mostra o estado real da sincronização."
        actions={
          <Button size="lg" onClick={handleSync} disabled={syncing}>
            {syncing ? 'Sincronizando...' : 'Reavaliar agora'}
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
              <Tag tone={s.synced ? 'ok' : 'muted'}>{s.synced ? 'Sincronizada' : 'Pendente'}</Tag>
              <div>{s.sync}</div>
              <div>{s.info}</div>
            </RowSide>
          </Row>
        ))}
      </ListCard>
    </>
  )
}
