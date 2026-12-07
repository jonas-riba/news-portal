import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { describe, expect, it, vi } from 'vitest'
import { App } from './App'
import { AuthProvider } from './lib/auth'

type Handler = (url: string, init?: RequestInit) => [number, unknown]

function serve(handler: Handler) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const [status, body] = handler(String(input), init)
    return new Response(status === 204 ? null : JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    })
  })
}

function renderApp(path = '/') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <AuthProvider>
          <App />
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const SESSION = { user: { id: 1, username: 'admin', role: 'admin' }, csrf_token: 'csrf-1' }
const WORKER = { online: true, leader: { hostname: 'worker-1' }, last_seen_at: new Date().toISOString(), workers: [] }
const DASHBOARD = {
  news: { new_today: 4, unread: 120, important_unread: 3 },
  vulnerabilities: null,
  latest_important: [
    {
      id: 7,
      title: 'Setup Assistant legacy deprecation for Apple enrollment profiles',
      url: 'https://learn.microsoft.com/x',
      source_name: 'Intune — What’s new',
      importance: 'critical',
      published_at: '2026-11-30T00:00:00Z',
      categories: ['intune'],
    },
  ],
  collection: {
    last_success: { id: 2, status: 'succeeded', finished_at: new Date().toISOString() },
    last_run: { id: 2, status: 'succeeded', error_summary: null },
    failing_sources: 0,
    next_scheduled_at: '2026-12-08T05:00:00Z',
    schedule: 'daily 06:00 Europe/Zurich',
    worker: WORKER,
  },
}
const ARTICLE = {
  id: 11,
  title: 'Maintenance windows for Windows updates',
  url: 'https://learn.microsoft.com/intune#maint',
  source_key: 'intune-whats-new',
  source_name: 'Intune — What’s new',
  published_at: '2026-11-16T00:00:00Z',
  collected_at: '2026-12-07T06:00:00Z',
  content_changed_at: null,
  summary: 'Admins can now define maintenance windows.',
  categories: ['intune', 'windows'],
  categorisation_confidence: 1,
  relevance_score: 66,
  importance: 'normal',
  also_seen_in: [],
  is_read: false,
  is_bookmarked: false,
}

describe('App', () => {
  it('redirects to the login page when not signed in', async () => {
    serve(() => [401, { detail: 'Not authenticated' }])
    renderApp('/')
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument()
  })

  it('shows the server error for bad credentials, then signs in to the dashboard', async () => {
    let attempts = 0
    serve((url) => {
      if (url.endsWith('/api/auth/me')) return [401, { detail: 'Not authenticated' }]
      if (url.endsWith('/api/auth/login')) {
        attempts += 1
        return attempts === 1 ? [401, { detail: 'Invalid username or password' }] : [200, SESSION]
      }
      if (url.endsWith('/api/dashboard')) return [200, DASHBOARD]
      return [404, { detail: 'Not Found' }]
    })
    const user = userEvent.setup()
    renderApp('/')
    await user.type(await screen.findByLabelText('Username'), 'admin')
    await user.type(screen.getByLabelText('Password'), 'wrong password')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password')
    expect(screen.getByLabelText('Password')).toHaveValue('')

    await user.type(screen.getByLabelText('Password'), 'correct password')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    expect(await screen.findByText('Setup Assistant legacy deprecation for Apple enrollment profiles')).toBeInTheDocument()
    expect(screen.getByText('120')).toBeInTheDocument()
  })

  it('never shows vulnerability counts before they exist (M5)', async () => {
    serve((url) => (url.endsWith('/api/auth/me') ? [200, SESSION] : url.endsWith('/api/dashboard') ? [200, DASHBOARD] : [404, {}]))
    renderApp('/')
    const section = await screen.findByRole('region', { name: 'Vulnerabilities' })
    expect(within(section).getAllByText('Available from milestone M5')).toHaveLength(3)
    expect(within(section).queryByText('0')).toBeNull()
  })

  it('lists news and toggles a bookmark with the CSRF token', async () => {
    const fetchMock = serve((url, init) => {
      if (url.endsWith('/api/auth/me')) return [200, SESSION]
      if (url.includes('/api/news/facets')) return [200, { categories: [{ key: 'intune', label: 'Intune', count: 1 }], sources: [], importance: [] }]
      if (url.includes('/api/news/11/state')) return [200, { ...ARTICLE, ...JSON.parse(String(init?.body)) }]
      if (url.includes('/api/news')) return [200, { items: [ARTICLE], total: 1, page: 1, page_size: 25 }]
      return [404, {}]
    })
    const user = userEvent.setup()
    renderApp('/news')
    expect(await screen.findByText('Maintenance windows for Windows updates')).toBeInTheDocument()
    expect(screen.getByText('Admins can now define maintenance windows.')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Bookmark' }))
    expect(await screen.findByRole('button', { name: 'Remove bookmark' })).toBeInTheDocument()
    const call = fetchMock.mock.calls.find(([u]) => String(u).includes('/state'))!
    expect((call[1]!.headers as Headers).get('X-CSRF-Token')).toBe('csrf-1')
    expect(JSON.parse(String(call[1]!.body))).toEqual({ is_bookmarked: true })
  })

  it('marks planned sections honestly', async () => {
    serve((url) => (url.endsWith('/api/auth/me') ? [200, SESSION] : [404, {}]))
    renderApp('/security')
    expect(await screen.findByText('Not available yet — planned for milestone M5')).toBeInTheDocument()
  })
})
