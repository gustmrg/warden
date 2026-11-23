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
  if (!isMaintainerSomewhere(me)) return <Navigate to="/vulnerabilities" replace />
  const admin = isAdmin(me)
  const channelName = (id: string) => channels.find((c) => c.id === id)?.name ?? id

  return (
    <>
      <PageHeader
        title="Alerts"
        sub="Channels are configured at the organization level. Rules inherit defaults and can be overridden per client or project."
      />
      <Note>
        On a project's first ingestion, Warden sends a single baseline summary instead of flooding channels with historical findings.
      </Note>

      <SectionHeader
        title="Channels"
        action={
          admin && (
            <Button variant="outline" size="lg" onClick={simulateAction}>
              Add channel
            </Button>
          )
        }
      />
      <ListCard>
        {channels.map((c) => (
          <Row key={c.id}>
            <div className="min-w-0 flex-1">
              <RowTitle>{c.name}</RowTitle>
              <Muted>{c.type} · encrypted webhook (AWS KMS)</Muted>
            </div>
            {admin && (
              <Button variant="outline" size="lg" onClick={() => toast('Test message sent to channel (simulated)')}>
                Send test
              </Button>
            )}
          </Row>
        ))}
      </ListCard>

      <SectionHeader
        title="Rules"
        className="mt-5"
        action={
          <Button variant="outline" size="lg" onClick={simulateAction}>
            New rule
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

      <SectionTitle>Sample notification</SectionTitle>
      <PaddedCard>
        <Chips className="mb-1.5">
          <SeverityTag sev="critical" />
          <KevTag />
          <Tag tone="warn">SLA: 7d</Tag>
        </Chips>
        <RowTitle>aurora-conciliacao — CVE-2021-44228 (Log4Shell)</RowTitle>
        <Muted className="mt-1">
          <Mono>log4j-core 2.14.1</Mono> (transitive via <Mono>spring-boot-starter-log4j2</Mono>) · production.
        </Muted>
        <div className="mt-1">
          Upgrade to <Mono className="font-bold">2.17.1</Mono>.{' '}
          <Link to="/vulnerabilities" className="text-primary hover:underline">
            Open in dashboard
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
