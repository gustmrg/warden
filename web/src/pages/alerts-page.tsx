import type { ReactNode } from 'react'
import { Link, Navigate } from 'react-router'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Chips, ListCard, Mono, Muted, Note, PaddedCard, PageHeader, Row, RowTitle, SectionTitle } from '@/components/page'
import { KevTag, SeverityTag, Tag } from '@/components/tags'
import { channels, rules } from '@/mocks/data'
import { isAdmin, isMaintainerSomewhere } from '@/lib/domain'
import { simulateAction } from '@/lib/simulate'
import { useSession } from '@/providers/session'

export function AlertsPage() {
  const { me } = useSession()
  if (!isMaintainerSomewhere(me)) return <Navigate to="/fila" replace />
  const admin = isAdmin(me)
  const channelName = (id: string) => channels.find(c => c.id === id)?.name ?? id

  return (
    <>
      <PageHeader title="Alertas" sub="Canais cadastrados na organização. Regras têm padrão herdado e podem ser sobrescritas por cliente ou projeto." />
      <Note>
        Na primeira ingestão de um projeto, o Warden envia apenas um resumo de baseline (sem disparar alertas individuais pelo passivo
        histórico).
      </Note>

      <SectionHeader
        title="Canais"
        action={
          admin && (
            <Button variant="outline" size="lg" onClick={simulateAction}>
              Adicionar canal
            </Button>
          )
        }
      />
      <ListCard>
        {channels.map(c => (
          <Row key={c.id}>
            <div className="min-w-0 flex-1">
              <RowTitle>{c.name}</RowTitle>
              <Muted>{c.type} · webhook criptografado (AWS KMS)</Muted>
            </div>
            {admin && (
              <Button variant="outline" size="lg" onClick={() => toast('Mensagem de teste enviada ao canal (simulado)')}>
                Enviar teste
              </Button>
            )}
          </Row>
        ))}
      </ListCard>

      <SectionHeader
        title="Regras"
        className="mt-5"
        action={
          <Button variant="outline" size="lg" onClick={simulateAction}>
            Nova regra
          </Button>
        }
      />
      <ListCard>
        {rules.map((r, i) => (
          <Row key={i}>
            <div className="min-w-0 flex-1">
              <RowTitle>
                {r.when} → {channelName(r.channel)}
              </RowTitle>
              <Muted>
                {r.scope}: {r.target}
              </Muted>
            </div>
            <Tag>{r.mode}</Tag>
          </Row>
        ))}
      </ListCard>

      <SectionTitle>Exemplo de mensagem</SectionTitle>
      <PaddedCard>
        <Chips className="mb-1.5">
          <SeverityTag sev="critical" />
          <KevTag />
          <Tag tone="warn">SLA: 7d</Tag>
        </Chips>
        <RowTitle>aurora-conciliacao — CVE-2021-44228 (Log4Shell)</RowTitle>
        <Muted className="mt-1">
          <Mono>log4j-core 2.14.1</Mono> (transitiva via <Mono>spring-boot-starter-log4j2</Mono>) · produção.
        </Muted>
        <div className="mt-1">
          Atualize para <Mono className="font-bold">2.17.1</Mono>.{' '}
          <Link to="/vulnerabilidades/f1" className="text-primary hover:underline">
            Abrir no painel
          </Link>
        </div>
      </PaddedCard>
    </>
  )
}

function SectionHeader({ title, action, className }: { title: string; action?: ReactNode; className?: string }) {
  return (
    <div className={`mb-2 flex flex-wrap items-center gap-3 ${className ?? ''}`}>
      <h2 className="flex-1 text-sm font-semibold">{title}</h2>
      {action}
    </div>
  )
}
