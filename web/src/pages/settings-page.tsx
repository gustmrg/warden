import { DetailItem, DetailList, Field, PaddedCard, PageHeader, SectionTitle } from '@/components/page'
import { Segmented } from '@/components/segmented'
import { Tag } from '@/components/tags'
import { ROLE_LABEL, roleScopeLabel } from '@/lib/domain'
import { useSession } from '@/providers/session'
import { useTheme, type Theme } from '@/providers/theme'

export function SettingsPage() {
  const { me, myProjects } = useSession()
  const { theme, setTheme } = useTheme()

  return (
    <>
      <PageHeader title="Settings" sub="Your account and personal preferences." />

      <SectionTitle className="mt-0">Account</SectionTitle>
      <PaddedCard>
        <DetailList>
          <DetailItem label="Name">{me.name}</DetailItem>
          <DetailItem label="Email">{me.email}</DetailItem>
          <DetailItem label="Access">
            <div className="flex flex-wrap gap-1.25">
              {me.roles.map((r, i) => (
                <Tag key={i}>
                  {ROLE_LABEL[r.role]} · {roleScopeLabel(r)}
                </Tag>
              ))}
            </div>
          </DetailItem>
          <DetailItem label="Visible projects">{myProjects.length}</DetailItem>
          <DetailItem label="Authentication">Simulated (OIDC login not yet implemented)</DetailItem>
        </DetailList>
      </PaddedCard>

      <SectionTitle>Appearance</SectionTitle>
      <PaddedCard>
        <Field label="Theme" className="mb-0">
          <Segmented
            value={theme}
            onChange={(v) => setTheme(v as Theme)}
            options={[
              ['light', 'Light'],
              ['dark', 'Dark'],
            ]}
          />
        </Field>
      </PaddedCard>
    </>
  )
}
