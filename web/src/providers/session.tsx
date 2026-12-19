import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type ReactNode,
  type SetStateAction,
} from 'react'
import { toast } from 'sonner'
import {
  fetchAlertChannelsApi,
  fetchAuthMeApi,
  fetchDashboardData,
  fetchActivityApi,
  fetchRemediationsApi,
  linkFindingTicketApi,
  logoutApi,
  setUnauthorizedHandler,
  triageFindingApi,
} from '@/lib/api'
import { isMaintainerSomewhere, setRuntimeCatalog, visibleProjects } from '@/lib/domain'
import { ACTIVE_STATUSES } from '@/lib/remediation-runs'
import type { AlertChannel, Finding, Group, Project, Source, User } from '@/types/domain'

export type Decision = { status: 'accepted'; why: string; expires: string } | { status: 'na'; why: string }

interface SessionContextValue {
  user: User | null
  authLoading: boolean
  logout: () => Promise<void>
  groups: Group[]
  projects: Project[]
  findings: Finding[]
  sources: Source[]
  /** null enquanto não carregou (ou se falhou); a tela de alertas busca por conta própria nesse caso. */
  alertChannels: AlertChannel[] | null
  setAlertChannels: Dispatch<SetStateAction<AlertChannel[] | null>>
  loading: boolean
  apiError: string | null
  activeRemediationCount: number
  /** Finding changes since the user last opened What's new. */
  unseenActivityCount: number
  /** Bumps when the server reports new data, so What's new can reload. */
  activityTick: number
  refreshUnseenActivity: () => Promise<void>
  remediationTick: number
  notifyRemediationChange: () => void
  securityScanTick: number
  notifySecurityScanChange: () => void
  refresh: () => Promise<void>
  decide: (findingId: string, decision: Decision) => Promise<void>
  reopen: (findingId: string) => Promise<void>
  linkTicket: (findingId: string, externalIssueUrl: string | null) => Promise<void>
}

const SessionContext = createContext<SessionContextValue | null>(null)

export function SessionProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [authLoading, setAuthLoading] = useState(true)
  const [groups, setGroups] = useState<Group[]>([])
  const [projects, setProjects] = useState<Project[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [sources, setSources] = useState<Source[]>([])
  const [alertChannels, setAlertChannels] = useState<AlertChannel[] | null>(null)
  // True until the signed-in user's first dashboard load finishes, so detail pages wait instead of
  // reading the still-empty project and finding lists as "not found" and redirecting away.
  const [loading, setLoading] = useState(true)
  const [apiError, setApiError] = useState<string | null>(null)
  const [activeRemediationCount, setActiveRemediationCount] = useState(0)
  const [unseenActivityCount, setUnseenActivityCount] = useState(0)
  const [activityTick, setActivityTick] = useState(0)
  const [remediationTick, setRemediationTick] = useState(0)
  const notifyRemediationChange = useCallback(() => setRemediationTick((n) => n + 1), [])
  const [securityScanTick, setSecurityScanTick] = useState(0)
  const notifySecurityScanChange = useCallback(() => setSecurityScanTick((n) => n + 1), [])

  useEffect(() => {
    let active = true
    fetchAuthMeApi()
      .then((me) => {
        if (active) setUser(me)
      })
      .catch(() => {
        if (active) setUser(null)
      })
      .finally(() => {
        if (active) setAuthLoading(false)
      })
    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    if (!user) return
    setUnauthorizedHandler(() => {
      toast.info('Your session expired. Sign in again.', { id: 'session-expired' })
      setUser(null)
    })
    return () => setUnauthorizedHandler(null)
  }, [user])

  const refreshInFlight = useRef(false)
  const refreshQueued = useRef(false)

  const loadDashboard = useCallback(async (silent: boolean) => {
    if (refreshInFlight.current) {
      refreshQueued.current = true
      return
    }
    refreshInFlight.current = true
    let isSilent = silent
    try {
      while (true) {
        if (!isSilent) setLoading(true)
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
        if (!refreshQueued.current) break
        refreshQueued.current = false
        isSilent = true
      }
    } finally {
      refreshInFlight.current = false
    }
  }, [])

  const refresh = useCallback(() => loadDashboard(false), [loadDashboard])

  const loadActiveRemediationCount = useCallback(async () => {
    try {
      const runs = await fetchRemediationsApi({ limit: 200 })
      setActiveRemediationCount(runs.filter((r) => ACTIVE_STATUSES.has(r.status)).length)
    } catch {
      // keep the last known count on transient errors
    }
  }, [])

  const refreshUnseenActivity = useCallback(async () => {
    try {
      const page = await fetchActivityApi({ limit: 1 })
      setUnseenActivityCount(page.unseenCount)
    } catch {
      // keep the last known count on transient errors
    }
  }, [])

  useEffect(() => {
    if (!user) {
      setUnseenActivityCount(0)
      setGroups([])
      setProjects([])
      setFindings([])
      setSources([])
      setAlertChannels(null)
      setActiveRemediationCount(0)
      setLoading(true)
      return
    }
    void loadDashboard(false)
    void refreshUnseenActivity()
    if (isMaintainerSomewhere(user)) {
      fetchAlertChannelsApi()
        .then(setAlertChannels)
        .catch(() => {
          // mantém null: a tela de alertas refaz a busca e mostra o erro
        })
    }

    const events = new EventSource('/api/v1/events', { withCredentials: true })
    const handleUpdate = (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(String(ev.data)) as { type?: string }
        if (parsed.type === 'remediation_updated') {
          setRemediationTick((n) => n + 1)
        }
        if (
          parsed.type === 'security_scan_ingested' ||
          parsed.type === 'security_scan_completed' ||
          parsed.type === 'security_scan_updated' ||
          parsed.type === 'security_finding_updated' ||
          parsed.type === 'project_target_updated'
        ) {
          setSecurityScanTick((n) => n + 1)
        }
      } catch {
        // ignore non-JSON payloads
      }
      void loadDashboard(true)
      void refreshUnseenActivity()
      setActivityTick((n) => n + 1)
    }
    events.addEventListener('update', handleUpdate)

    const handleVisibility = () => {
      if (document.visibilityState === 'visible') {
        void loadDashboard(true)
        void loadActiveRemediationCount()
        void refreshUnseenActivity()
      }
    }
    document.addEventListener('visibilitychange', handleVisibility)

    return () => {
      events.removeEventListener('update', handleUpdate)
      events.close()
      document.removeEventListener('visibilitychange', handleVisibility)
    }
  }, [user, loadDashboard, loadActiveRemediationCount, refreshUnseenActivity])

  useEffect(() => {
    if (!user) return
    let active = true
    fetchRemediationsApi({ limit: 200 })
      .then((runs) => {
        if (active) setActiveRemediationCount(runs.filter((r) => ACTIVE_STATUSES.has(r.status)).length)
      })
      .catch(() => {
        // keep the last known count on transient errors
      })
    return () => {
      active = false
    }
  }, [user, remediationTick])

  useEffect(() => {
    if (!user || activeRemediationCount === 0) return
    const id = window.setInterval(() => {
      void loadActiveRemediationCount()
    }, 5000)
    return () => window.clearInterval(id)
  }, [user, activeRemediationCount, loadActiveRemediationCount])

  const logout = async () => {
    try {
      await logoutApi()
    } catch {
      // limpa estado local mesmo se a requisição falhar
    }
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
        authLoading,
        logout,
        groups,
        projects,
        findings,
        sources,
        alertChannels,
        setAlertChannels,
        loading,
        apiError,
        activeRemediationCount,
        unseenActivityCount,
        activityTick,
        refreshUnseenActivity,
        remediationTick,
        notifyRemediationChange,
        securityScanTick,
        notifySecurityScanChange,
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
  const { user, authLoading, logout } = useSessionContext()
  return { user, authLoading, logout }
}

/** Sessão do usuário logado. Só pode ser usado dentro das rotas protegidas. */
export function useSession(): Omit<SessionContextValue, 'user' | 'authLoading' | 'logout'> & {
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
    activeRemediationCount,
    unseenActivityCount,
    activityTick,
    refreshUnseenActivity,
    remediationTick,
    notifyRemediationChange,
    securityScanTick,
    notifySecurityScanChange,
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
    activeRemediationCount,
    unseenActivityCount,
    activityTick,
    refreshUnseenActivity,
    remediationTick,
    notifyRemediationChange,
    securityScanTick,
    notifySecurityScanChange,
    refresh,
    myProjects,
    myFindings,
    decide,
    reopen,
    linkTicket,
  }
}
