import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type Dispatch,
  type ReactNode,
  type SetStateAction,
} from 'react'
import { toast } from 'sonner'
import { users } from '@/mocks/data'
import { fetchAlertChannelsApi, fetchDashboardData, linkFindingTicketApi, triageFindingApi } from '@/lib/api'
import { setRuntimeCatalog, visibleProjects } from '@/lib/domain'
import type { AlertChannel, Finding, Group, Project, Source, User } from '@/types/domain'

export type Decision = { status: 'accepted'; why: string; expires: string } | { status: 'na'; why: string }

const STORAGE_KEY = 'warden-user'

interface SessionContextValue {
  user: User | null
  login: (id: string) => void
  logout: () => void
  groups: Group[]
  projects: Project[]
  findings: Finding[]
  sources: Source[]
  /** null enquanto não carregou (ou se falhou); a tela de alertas busca por conta própria nesse caso. */
  alertChannels: AlertChannel[] | null
  setAlertChannels: Dispatch<SetStateAction<AlertChannel[] | null>>
  loading: boolean
  apiError: string | null
  refresh: () => Promise<void>
  decide: (findingId: string, decision: Decision) => Promise<void>
  reopen: (findingId: string) => Promise<void>
  linkTicket: (findingId: string, externalIssueUrl: string | null) => Promise<void>
}

const SessionContext = createContext<SessionContextValue | null>(null)

function readStoredUser(): User | null {
  try {
    const id = localStorage.getItem(STORAGE_KEY)
    return users.find((u) => u.id === id) ?? users[0] ?? null
  } catch {
    return users[0] ?? null
  }
}

function storeUser(id: string | null) {
  try {
    if (id) localStorage.setItem(STORAGE_KEY, id)
    else localStorage.removeItem(STORAGE_KEY)
  } catch {
    // armazenamento indisponível
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(readStoredUser)
  const [groups, setGroups] = useState<Group[]>([])
  const [projects, setProjects] = useState<Project[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [sources, setSources] = useState<Source[]>([])
  const [alertChannels, setAlertChannels] = useState<AlertChannel[] | null>(null)
  const [loading, setLoading] = useState(true)
  const [apiError, setApiError] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    try {
      const data = await fetchDashboardData()
      setRuntimeCatalog({
        projects: data.projects,
        groups: data.groups,
        advisories: data.advisories,
      })
      setGroups(data.groups)
      setProjects(data.projects)
      setFindings(data.findings)
      setSources(data.sources)
      setApiError(null)
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to load data from the API'
      setApiError(msg)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  useEffect(() => {
    fetchAlertChannelsApi()
      .then(setAlertChannels)
      .catch(() => {
        // mantém null: a tela de alertas refaz a busca e mostra o erro
      })
  }, [])

  const login = (id: string) => {
    storeUser(id)
    setUser(users.find((u) => u.id === id) ?? null)
  }

  const logout = () => {
    storeUser(null)
    setUser(null)
  }

  const decide = async (id: string, d: Decision) => {
    if (!user) return
    try {
      if (d.status === 'accepted') {
        await triageFindingApi(id, {
          status: 'accepted',
          justification: d.why,
          acceptedExpiresAt: new Date(`${d.expires}T23:59:59Z`).toISOString(),
          decidedBy: user.name,
        })
      } else {
        await triageFindingApi(id, {
          status: 'not_applicable',
          justification: d.why,
          decidedBy: user.name,
        })
      }
      await refresh()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save decision')
      throw err
    }
  }

  const reopen = async (id: string) => {
    if (!user) return
    try {
      await triageFindingApi(id, { status: 'open', note: `Reopened by ${user.name}` })
      await refresh()
      toast.success('Vulnerability reopened')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to reopen vulnerability')
    }
  }

  const linkTicket = async (id: string, externalIssueUrl: string | null) => {
    if (!user) return
    try {
      await linkFindingTicketApi(id, { externalIssueUrl, decidedBy: user.name })
      await refresh()
      toast.success(externalIssueUrl ? 'External ticket linked' : 'External ticket unlinked')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update external ticket')
      throw err
    }
  }

  return (
    <SessionContext.Provider
      value={{
        user,
        login,
        logout,
        groups,
        projects,
        findings,
        sources,
        alertChannels,
        setAlertChannels,
        loading,
        apiError,
        refresh,
        decide,
        reopen,
        linkTicket,
      }}
    >
      {children}
    </SessionContext.Provider>
  )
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
  const {
    user,
    groups,
    projects,
    findings,
    sources,
    alertChannels,
    setAlertChannels,
    loading,
    apiError,
    refresh,
    decide,
    reopen,
    linkTicket,
  } = useSessionContext()
  const myProjects = useMemo(() => (user ? visibleProjects(user, projects) : []), [user, projects])
  const myFindings = useMemo(() => {
    const ids = new Set(myProjects.map((p) => p.id))
    return findings.filter((f) => ids.has(f.project))
  }, [findings, myProjects])

  if (!user) throw new Error('useSession exige um usuário logado')
  return {
    me: user,
    groups,
    projects,
    findings,
    sources,
    alertChannels,
    setAlertChannels,
    loading,
    apiError,
    refresh,
    myProjects,
    myFindings,
    decide,
    reopen,
    linkTicket,
  }
}
