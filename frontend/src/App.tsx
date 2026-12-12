import type { ReactNode } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router'
import { AppLayout } from '@/components/AppLayout'
import { useAuth } from '@/lib/auth'
import { useThemeSync } from '@/lib/theme'
import { CollectionPage } from '@/pages/CollectionPage'
import { DashboardPage } from '@/pages/DashboardPage'
import { IncidentsPage } from '@/pages/IncidentsPage'
import { LoginPage } from '@/pages/LoginPage'
import { NewsPage } from '@/pages/NewsPage'
import { PatchTuesdayPage } from '@/pages/PatchTuesdayPage'
import { ProductsPage } from '@/pages/ProductsPage'
import { ReportPage } from '@/pages/ReportPage'
import { SecurityPage } from '@/pages/SecurityPage'
import { SettingsPage } from '@/pages/SettingsPage'
import { SourcesPage } from '@/pages/SourcesPage'
import { TenantPage } from '@/pages/TenantPage'
import { TrendsPage } from '@/pages/TrendsPage'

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
  { path: '/security', element: <SecurityPage /> },
  { path: '/patch-tuesday', element: <PatchTuesdayPage /> },
  { path: '/products', element: <ProductsPage /> },
  { path: '/cyberattacks', element: <IncidentsPage /> },
  { path: '/tenant', element: <TenantPage /> },
  { path: '/trends', element: <TrendsPage /> },
  { path: '/report', element: <ReportPage /> },
  { path: '/sources', element: <SourcesPage /> },
  { path: '/collection', element: <CollectionPage /> },
  { path: '/settings', element: <SettingsPage /> },
]

export function App() {
  useThemeSync()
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
