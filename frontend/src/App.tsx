import { type ComponentType, type ReactNode, Suspense, lazy } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router'
import { AppLayout } from '@/components/AppLayout'
import { useAuth } from '@/lib/auth'
import { useThemeSync } from '@/lib/theme'
import { DashboardPage } from '@/pages/DashboardPage'
import { LoginPage } from '@/pages/LoginPage'

// Dashboard and login are the first screens and stay in the main bundle; every other page is loaded
// on first visit, which keeps the initial download small.
function page<K extends string>(load: () => Promise<Record<K, ComponentType>>, name: K) {
  return lazy(() => load().then((m) => ({ default: m[name] })))
}
const NewsPage = page(() => import('@/pages/NewsPage'), 'NewsPage')
const SecurityPage = page(() => import('@/pages/SecurityPage'), 'SecurityPage')
const PatchTuesdayPage = page(() => import('@/pages/PatchTuesdayPage'), 'PatchTuesdayPage')
const ProductsPage = page(() => import('@/pages/ProductsPage'), 'ProductsPage')
const IncidentsPage = page(() => import('@/pages/IncidentsPage'), 'IncidentsPage')
const TenantPage = page(() => import('@/pages/TenantPage'), 'TenantPage')
const TrendsPage = page(() => import('@/pages/TrendsPage'), 'TrendsPage')
const ReportPage = page(() => import('@/pages/ReportPage'), 'ReportPage')
const SourcesPage = page(() => import('@/pages/SourcesPage'), 'SourcesPage')
const CollectionPage = page(() => import('@/pages/CollectionPage'), 'CollectionPage')
const SettingsPage = page(() => import('@/pages/SettingsPage'), 'SettingsPage')

function PageLoading() {
  return (
    <div className="py-16 text-center text-sm text-muted-foreground" role="status">
      Loading…
    </div>
  )
}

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
  return (
    <AppLayout>
      <Suspense fallback={<PageLoading />}>{children}</Suspense>
    </AppLayout>
  )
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
