import { Field } from '@/components/page'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { ROLE_LABEL } from '@/lib/domain'
import type { Role } from '@/types/domain'

export type ScopeType = 'organization' | 'group' | 'project'

export interface RoleScope {
  role: Role
  scopeType: ScopeType
  scopeId: string
}

const ROLE_DESCRIPTIONS: Record<Role, string> = {
  admin: 'Organization-wide only. Manages members, alert channels, and integrations.',
  maintainer: 'Configures projects and alert rules, triages findings, and accepts risk.',
  reader: 'Views the queue and the projects they can access.',
}

/** Role, scope and group/project pickers. Admin is organization-wide, so choosing it resets the scope. */
export function RoleScopeFields({
  value,
  onChange,
  groups,
  projects,
}: {
  value: RoleScope
  onChange: (next: RoleScope) => void
  groups: { id: string; name: string }[]
  projects: { id: string; name: string }[]
}) {
  const targets = value.scopeType === 'group' ? groups : projects

  return (
    <>
      <div className="grid grid-cols-2 gap-3 max-sm:grid-cols-1">
        <Field label="Role" className="mb-0">
          <Select
            value={value.role}
            onValueChange={(v) => {
              const role = v as Role
              onChange(role === 'admin' ? { role, scopeType: 'organization', scopeId: '' } : { ...value, role })
            }}
          >
            <SelectTrigger className="w-full">
              <SelectValue>{ROLE_LABEL[value.role]}</SelectValue>
            </SelectTrigger>
            <SelectContent className="max-w-80">
              {(Object.keys(ROLE_DESCRIPTIONS) as Role[]).map((role) => (
                <SelectItem key={role} value={role} className="items-start py-1.5">
                  <span className="grid gap-0.5 whitespace-normal">
                    <span className="font-medium">{ROLE_LABEL[role]}</span>
                    <span className="text-xs text-muted-foreground">{ROLE_DESCRIPTIONS[role]}</span>
                  </span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
        <Field label="Scope" className="mb-0">
          <Select
            value={value.scopeType}
            disabled={value.role === 'admin'}
            onValueChange={(v) => onChange({ ...value, scopeType: v as ScopeType, scopeId: '' })}
          >
            <SelectTrigger className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="organization">Organization</SelectItem>
              <SelectItem value="group">Group</SelectItem>
              <SelectItem value="project">Project</SelectItem>
            </SelectContent>
          </Select>
        </Field>
      </div>

      {value.scopeType !== 'organization' && (
        <Field label={value.scopeType === 'group' ? 'Client group' : 'Project'} className="mb-0">
          <Select value={value.scopeId} onValueChange={(scopeId) => onChange({ ...value, scopeId })}>
            <SelectTrigger className="w-full">
              <SelectValue placeholder={value.scopeType === 'group' ? 'Select group' : 'Select project'} />
            </SelectTrigger>
            <SelectContent>
              {targets.map((t) => (
                <SelectItem key={t.id} value={t.id}>
                  {t.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
      )}
    </>
  )
}
