import { createContext, useContext, useMemo, useState, type ReactNode } from 'react'
import { initialFindings, users } from '@/mocks/data'
import { TODAY_ISO, formatDate } from '@/lib/dates'
import { STATUS_LABEL, visibleProjects } from '@/lib/domain'
import type { Finding, Project, User } from '@/types/domain'

export type Decision = { status: 'accepted'; why: string; expires: string } | { status: 'na'; why: string }

const STORAGE_KEY = 'warden-user'

interface SessionContextValue {
  user: User | null
  login: (id: string) => void
  logout: () => void
  /** Todos os achados (a API filtraria por permissão; aqui o filtro fica em `myFindings`). */
  findings: Finding[]
  decide: (findingId: string, decision: Decision) => void
  reopen: (findingId: string) => void
}

const SessionContext = createContext<SessionContextValue | null>(null)

function readStoredUser(): User | null {
  try {
    const id = localStorage.getItem(STORAGE_KEY)
    return users.find(u => u.id === id) ?? null
  } catch {
    return null
  }
}

function storeUser(id: string | null) {
  try {
    if (id) localStorage.setItem(STORAGE_KEY, id)
    else localStorage.removeItem(STORAGE_KEY)
  } catch {
    // armazenamento indisponível: a sessão vale até o refresh
  }
}

/**
 * Sessão simulada até existir login OIDC: o usuário é escolhido na tela de login
 * e as decisões de triagem ficam só em memória (compartilhadas entre usuários, como numa API).
 */
export function SessionProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(readStoredUser)
  const [findings, setFindings] = useState<Finding[]>(initialFindings)

  const login = (id: string) => {
    storeUser(id)
    setUser(users.find(u => u.id === id) ?? null)
  }

  const logout = () => {
    storeUser(null)
    setUser(null)
  }

  const appendEvent = (id: string, change: (f: Finding, actor: User) => Partial<Finding>, text: (actor: User) => string) => {
    if (!user) return
    setFindings(list =>
      list.map(f => (f.id === id ? { ...f, ...change(f, user), events: [...f.events, { date: TODAY_ISO, text: text(user) }] } : f)),
    )
  }

  const decide = (id: string, d: Decision) => {
    const expires = d.status === 'accepted' ? d.expires : undefined
    const suffix = expires ? ` (expira em ${formatDate(expires)})` : ''
    appendEvent(
      id,
      (_, actor) => ({ status: d.status, why: d.why, by: actor.id, expires }),
      actor => `${STATUS_LABEL[d.status]} por ${actor.name}${suffix}`,
    )
  }

  const reopen = (id: string) =>
    appendEvent(
      id,
      () => ({ status: 'open', why: undefined, by: undefined, expires: undefined }),
      actor => `Reaberta por ${actor.name}`,
    )

  return <SessionContext.Provider value={{ user, login, logout, findings, decide, reopen }}>{children}</SessionContext.Provider>
}

function useSessionContext() {
  const ctx = useContext(SessionContext)
  if (!ctx) throw new Error('useSession/useAuth devem ser usados dentro de SessionProvider')
  return ctx
}

/** Estado de autenticação; o usuário pode ser nulo. Para a tela de login e o guard de rotas. */
export function useAuth() {
  const { user, login, logout } = useSessionContext()
  return { user, login, logout }
}

/** Sessão do usuário logado. Só pode ser usado dentro das rotas protegidas. */
export function useSession(): Omit<SessionContextValue, 'user' | 'login' | 'logout'> & {
  me: User
  myProjects: Project[]
  myFindings: Finding[]
} {
  const { user, findings, decide, reopen } = useSessionContext()
  const myProjects = useMemo(() => (user ? visibleProjects(user) : []), [user])
  const myFindings = useMemo(() => {
    const ids = new Set(myProjects.map(p => p.id))
    return findings.filter(f => ids.has(f.project))
  }, [findings, myProjects])

  if (!user) throw new Error('useSession exige um usuário logado')
  return { me: user, findings, myProjects, myFindings, decide, reopen }
}
