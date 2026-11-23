import { DetailItem, DetailList, Field, PaddedCard, PageHeader, SectionTitle } from '@/components/page'
import { Segmented } from '@/components/segmented'
import { Tag } from '@/components/tags'
import { ROLE_LABEL, roleScopeLabel } from '@/lib/domain'
import { useSession } from '@/providers/session'
import { useTheme, type Theme } from '@/providers/theme'

/** Preferências do próprio usuário (não confundir com a configuração da organização). */
export function SettingsPage() {
  const { me, myProjects } = useSession()
  const { theme, setTheme } = useTheme()

  return (
    <>
      <PageHeader title="Configurações" sub="Sua conta e preferências pessoais." />

      <SectionTitle className="mt-0">Conta</SectionTitle>
      <PaddedCard>
        <DetailList>
          <DetailItem label="Nome">{me.name}</DetailItem>
          <DetailItem label="E-mail">{me.email}</DetailItem>
          <DetailItem label="Acessos">
            <div className="flex flex-wrap gap-1.25">
              {me.roles.map((r, i) => (
                <Tag key={i}>
                  {ROLE_LABEL[r.role]} · {roleScopeLabel(r)}
                </Tag>
              ))}
            </div>
          </DetailItem>
          <DetailItem label="Projetos visíveis">{myProjects.length}</DetailItem>
          <DetailItem label="Login">Simulado (o login via OIDC ainda não foi implementado)</DetailItem>
        </DetailList>
      </PaddedCard>

      <SectionTitle>Aparência</SectionTitle>
      <PaddedCard>
        <Field label="Tema" className="mb-0">
          <Segmented
            value={theme}
            onChange={v => setTheme(v as Theme)}
            options={[
              ['light', 'Claro'],
              ['dark', 'Escuro'],
            ]}
          />
        </Field>
      </PaddedCard>
    </>
  )
}
