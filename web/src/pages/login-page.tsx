import { useState, type FormEvent } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { UserAvatar } from '@/components/layout/user-avatar'
import { WardenLogo } from '@/components/layout/warden-logo'
import { users } from '@/mocks/data'
import { userScopeSummary } from '@/lib/domain'
import { useAuth } from '@/providers/session'

export interface LoginRedirectState {
  from?: string
}

/** Login simulado: escolha de um usuário fictício até o OIDC (Google, Microsoft, GitHub) existir. */
export function LoginPage() {
  const { user, login } = useAuth()
  const navigate = useNavigate()
  const from = (useLocation().state as LoginRedirectState | null)?.from ?? '/fila'
  const [selected, setSelected] = useState('')

  if (user) return <Navigate to={from} replace />

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!selected) return
    login(selected)
    navigate(from, { replace: true })
  }

  return (
    <div className="flex min-h-full items-center justify-center p-4">
      <Card className="w-full max-w-sm gap-5 px-6 py-6">
        <div className="flex flex-col items-center gap-2 text-center">
          <WardenLogo className="size-10" />
          <h1 className="text-xl font-bold tracking-tight">Entrar no Warden</h1>
          <p className="text-[13px] text-muted-foreground">
            Ambiente de demonstração: escolha um usuário fictício. O login com Google, Microsoft ou GitHub vem depois.
          </p>
        </div>

        <form onSubmit={submit} className="flex flex-col gap-4">
          <RadioGroup value={selected} onValueChange={setSelected} aria-label="Usuário" className="gap-1.5">
            {users.map(u => {
              const meta = userScopeSummary(u)
              return (
                <label
                  key={u.id}
                  htmlFor={`user-${u.id}`}
                  className="flex cursor-pointer items-center gap-3 rounded-lg border px-3 py-2.5 transition-colors hover:bg-hover has-[[data-state=checked]]:border-primary has-[[data-state=checked]]:bg-brand-soft"
                >
                  <UserAvatar initials={u.initials} role={meta.role} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px] font-semibold">{u.name}</div>
                    <div className="truncate text-xs text-muted-foreground">{meta.short}</div>
                  </div>
                  <RadioGroupItem id={`user-${u.id}`} value={u.id} />
                </label>
              )
            })}
          </RadioGroup>

          <Button type="submit" size="lg" disabled={!selected}>
            Entrar
          </Button>
        </form>
      </Card>
    </div>
  )
}
