import { Navigate, Outlet, Route, Routes, useLocation } from 'react-router'
import { AppLayout } from '@/components/layout/app-layout'
import { AgentRunsPage } from '@/pages/agent-runs-page'
import { AgentRunDetailPage } from '@/pages/agent-run-detail-page'
import { Spinner } from '@/components/ui/spinner'
import { AlertsPage } from '@/pages/alerts/alerts-page'
import { FindingPage } from '@/pages/finding/finding-page'
import { LoginPage, type LoginRedirectState } from '@/pages/login-page'
import { MembersPage } from '@/pages/members/members-page'
import { ProjectPage } from '@/pages/project/project-page'
import { ProjectsPage } from '@/pages/projects-page'
import { ReportsPage } from '@/pages/reports-page'
import { SecurityFindingDetailPage } from '@/pages/security-finding-detail-page'
import { SecurityScansPage } from '@/pages/security-scans-page'
import { VulnerabilitiesPage } from '@/pages/vulnerabilities-page'
import { WhatsNewPage } from '@/pages/whats-new-page'
import { SettingsPage } from '@/pages/settings-page'
import { IntegrationsPage } from '@/pages/integrations/integrations-page'
import { SourcesPage } from '@/pages/sources-page'
import { useAuth } from '@/providers/session'

function RequireAuth() {
  const { user, authLoading } = useAuth()
  const { pathname, search } = useLocation()
  if (authLoading) {
    return (
      <div className="flex min-h-full items-center justify-center p-8 text-muted-foreground">
        <Spinner className="size-5" />
      </div>
    )
  }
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
          <Route index element={<Navigate to="/projects" replace />} />
          <Route path="projects" element={<ProjectsPage />} />
          <Route path="projects/:id/:tab?" element={<ProjectPage />} />
          <Route path="vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="vulnerabilities/:id" element={<FindingPage />} />
          <Route path="whats-new" element={<WhatsNewPage />} />
          <Route path="security-scans" element={<SecurityScansPage />} />
          <Route path="security-scans/findings/:id" element={<SecurityFindingDetailPage />} />
          <Route path="agent-runs" element={<AgentRunsPage />} />
          <Route path="agent-runs/:id" element={<AgentRunDetailPage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route path="alerts/:tab?" element={<AlertsPage />} />
          <Route path="members" element={<MembersPage />} />
          <Route path="sources" element={<SourcesPage />} />
          <Route path="integrations/:tab?" element={<IntegrationsPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/projects" replace />} />
        </Route>
      </Route>
    </Routes>
  )
}
