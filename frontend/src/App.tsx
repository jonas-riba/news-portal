import type { ReactNode } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router'
import { AppLayout } from '@/components/AppLayout'
import { useAuth } from '@/lib/auth'
import { CollectionPage } from '@/pages/CollectionPage'
import { DashboardPage } from '@/pages/DashboardPage'
import { LoginPage } from '@/pages/LoginPage'
import { NewsPage } from '@/pages/NewsPage'
import { PlannedPage } from '@/pages/PlannedPage'
import { SettingsPage } from '@/pages/SettingsPage'
import { SourcesPage } from '@/pages/SourcesPage'

function RequireAuth({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth()
  const location = useLocation()
  if (loading) {
    return (
      <div className="flex min-h-dvh items-center justify-center text-sm text-muted-foreground" role="status">
        Loading…
      </div>
    )
  }
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />
  return <AppLayout>{children}</AppLayout>
}

const protectedRoutes: { path: string; element: ReactNode }[] = [
  { path: '/', element: <DashboardPage /> },
  { path: '/news', element: <NewsPage /> },
  {
    path: '/security',
    element: (
      <PlannedPage title="Security & Vulnerabilities" milestone="M5">
        CVEs from MSRC, NVD and the CISA Known Exploited Vulnerabilities catalog, with severity, CVSS, exploitation status, patches and
        matching confidence against your product inventory.
      </PlannedPage>
    ),
  },
  {
    path: '/products',
    element: (
      <PlannedPage title="Monitored Products" milestone="M6">
        An editable inventory (Intune, Teams, Windows, Edge, Chrome, NinjaOne, Huntress …) with aliases, CPE identifiers, vendors and
        version ranges, used to match vulnerabilities.
      </PlannedPage>
    ),
  },
  { path: '/sources', element: <SourcesPage /> },
  { path: '/collection', element: <CollectionPage /> },
  { path: '/settings', element: <SettingsPage /> },
]

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      {protectedRoutes.map((r) => (
        <Route key={r.path} path={r.path} element={<RequireAuth>{r.element}</RequireAuth>} />
      ))}
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
