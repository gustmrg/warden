import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { LinkButton, ListCard, Muted, Note, PageHeader, Row, RowSide, RowTitle } from '@/components/page'
import { NewProjectDialog } from '@/components/new-project-dialog'
import { Tag } from '@/components/tags'
import { triggerSyncApi } from '@/lib/api'
import { isMaintainerSomewhere } from '@/lib/domain'
import { useSession } from '@/providers/session'
import type { Source } from '@/types/domain'

export function SourcesPage() {
  const { me, sources, projects, loading, refresh } = useSession()
  const [syncing, setSyncing] = useState(false)
  const [creating, setCreating] = useState(false)

  // A reavaliação cobre todos os projetos da organização, não só os visíveis ao usuário
  const noProjects = !loading && projects.length === 0
  const noInventory = !loading && projects.length > 0 && projects.every((p) => !p.inventory)

  const handleSync = async () => {
    setSyncing(true)
    try {
      const res = await triggerSyncApi()
      await refresh()
      toast.success(`Re-evaluated ${res.syncedProjects} ${res.syncedProjects === 1 ? 'project' : 'projects'} against the sources`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to re-evaluate projects')
    } finally {
      setSyncing(false)
    }
  }

  const syncButton = (
    <Button size="lg" onClick={handleSync} disabled={syncing || noProjects}>
      {syncing && <Spinner data-icon="inline-start" />}
      {syncing ? 'Re-evaluating...' : 'Re-evaluate now'}
    </Button>
  )

  return (
    <>
      <PageHeader
        title="Sources"
        sub="Warden queries these sources on demand: every time a project is evaluated, on each new inventory and on each scheduled cycle. There is no separate sync to wait for."
        actions={
          noProjects ? (
            <Tooltip>
              <TooltipTrigger asChild>
                {/* Botão desabilitado não dispara eventos de ponteiro; o span recebe o hover do tooltip */}
                <span tabIndex={0}>{syncButton}</span>
              </TooltipTrigger>
              <TooltipContent side="bottom">There are no projects to re-evaluate yet.</TooltipContent>
            </Tooltip>
          ) : (
            syncButton
          )
        }
      />
      <NewProjectDialog open={creating} onOpenChange={setCreating} />

      {noProjects && (
        <Note>
          No source has been queried yet because there are no projects to evaluate.{' '}
          {isMaintainerSomewhere(me) ? (
            <LinkButton className="font-medium" onClick={() => setCreating(true)}>
              Add your first project
            </LinkButton>
          ) : (
            'Ask a maintainer or admin to add a project.'
          )}
        </Note>
      )}
      {noInventory && (
        <Note>
          No project has sent a dependency inventory yet. OSV and EPSS are queried once one does.{' '}
          <Link to="/projects" className="font-medium text-primary hover:underline">
            Go to projects
          </Link>
        </Note>
      )}

      <ListCard>
        {sources.map((s) => (
          <Row key={s.name}>
            <div className="min-w-0 flex-1">
              <RowTitle>{s.name}</RowTitle>
              <Muted>{s.role}</Muted>
              {s.trigger && <Muted className="mt-0.5 text-[12px] italic">{s.trigger}</Muted>}
            </div>
            <RowSide>
              <SourceStatus source={s} />
              {s.synced && <div>Last queried {s.sync}</div>}
              <div>{s.info}</div>
            </RowSide>
          </Row>
        ))}
      </ListCard>
    </>
  )
}

function SourceStatus({ source: s }: { source: Source }) {
  if (s.synced) return <Tag tone="ok">Queried</Tag>
  return <Tag tone="muted">{s.fallback ? 'Not needed yet' : 'Not queried yet'}</Tag>
}
