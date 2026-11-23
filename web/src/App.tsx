import { Navigate, Outlet, Route, Routes, useLocation } from 'react-router'
import { AppLayout } from '@/components/layout/app-layout'
import { AlertsPage } from '@/pages/alerts-page'
import { FindingPage } from '@/pages/finding/finding-page'
import { LoginPage, type LoginRedirectState } from '@/pages/login-page'
import { MembersPage } from '@/pages/members-page'
import { ProjectPage } from '@/pages/project/project-page'
import { ProjectsPage } from '@/pages/projects-page'
import { QueuePage } from '@/pages/queue-page'
import { ReportsPage } from '@/pages/reports-page'
import { SecretsPage } from '@/pages/secrets-page'
import { SettingsPage } from '@/pages/settings-page'
import { SourcesPage } from '@/pages/sources-page'
import { useAuth } from '@/providers/session'

function RequireAuth() {
  const { user } = useAuth()
  const { pathname, search } = useLocation()
  if (!user) {
    const state: LoginRedirectState = { from: pathname + search }
    return <Navigate to="/login" replace state={state} />
  }
  return <Outlet />
}

export default function App() {
  return (
    <Routes>
      <Route path="login" element={<LoginPage />} />
      <Route element={<RequireAuth />}>
        <Route element={<AppLayout />}>
          <Route index element={<Navigate to="/fila" replace />} />
          <Route path="fila" element={<QueuePage />} />
          <Route path="vulnerabilidades/:id" element={<FindingPage />} />
          <Route path="projetos" element={<ProjectsPage />} />
          <Route path="projetos/:id/:tab?" element={<ProjectPage />} />
          <Route path="relatorios" element={<ReportsPage />} />
          <Route path="segredos" element={<SecretsPage />} />
          <Route path="alertas" element={<AlertsPage />} />
          <Route path="membros" element={<MembersPage />} />
          <Route path="fontes" element={<SourcesPage />} />
          <Route path="configuracoes" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/fila" replace />} />
        </Route>
      </Route>
    </Routes>
  )
}
