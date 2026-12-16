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
  vulnerabilities: {
    new_today: 2,
    new_7d: 9,
    critical_30d: 1,
    exploited: 1,
    exploited_unconfirmed: 3,
    in_progress: 2,
    latest_exploited: [{ cve_id: 'CVE-2026-1000', title: 'Windows Kernel EoP', severity: 'high', cvss_score: 7.8, is_kev: true, kev_due_date: '2026-12-26' }],
  },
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
  incidents: {
    last_7d: 12,
    ransomware_7d: 7,
    dach_7d: 2,
    latest: [
      {
        id: 1, kind: 'ransomware', verification: 'claimed', organisation: 'SAATI Deutschland GmbH', domain: 'saati.com',
        title: 'SAATI Deutschland GmbH — claimed by the payload ransomware group', summary: 'German manufacturer.',
        url: 'https://www.ransomware.live/id/x', occurred_at: null, disclosed_at: '2026-12-08T06:45:00Z', country: 'DE',
        sector: 'Manufacturing', threat_actor: 'payload', records_affected: null, data_classes: [], tags: [],
        source_key: 'ransomware-live', source_name: 'ransomware.live',
      },
    ],
  },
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

  it('shows vulnerability widgets and exploited CVEs on the dashboard', async () => {
    serve((url) => (url.endsWith('/api/auth/me') ? [200, SESSION] : url.endsWith('/api/dashboard') ? [200, DASHBOARD] : [404, {}]))
    renderApp('/')
    const section = await screen.findByRole('region', { name: 'Vulnerabilities' })
    expect(await within(section).findByText('9 in the last 7 days')).toBeInTheDocument()
    expect(within(section).getByText('+3 unconfirmed · review')).toBeInTheDocument()
    expect(screen.getByText('CVE-2026-1000')).toBeInTheDocument()
    expect(screen.getByText('CISA due 2026-12-26')).toBeInTheDocument()
    expect(screen.getByText('SAATI Deutschland GmbH')).toBeInTheDocument()
    expect(screen.getByText('Claimed by attackers — unverified')).toBeInTheDocument()
    expect(screen.getByText('2 in CH/DE/AT')).toBeInTheDocument()
  })

  it('without sign-in (AUTH_MODE=none) offers no sign-out or password change', async () => {
    serve((url) =>
      url.endsWith('/api/auth/me') ? [200, { ...SESSION, auth_mode: 'none' }] : url.endsWith('/api/dashboard') ? [200, DASHBOARD] : [404, {}],
    )
    const user = userEvent.setup()
    renderApp('/')
    await user.click((await screen.findAllByRole('button', { name: 'Account menu' }))[0]!)
    expect(await screen.findByText(/access is secured by the proxy/)).toBeInTheDocument()
    expect(screen.queryByRole('menuitem', { name: /Sign out/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('menuitem', { name: /Change password/ })).not.toBeInTheDocument()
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

  it('lists matched vulnerabilities and opens the detail with match reasons', async () => {
    const vuln = {
      cve_id: 'CVE-2026-1000', title: 'Windows Kernel EoP', severity: 'high', cvss_score: 7.8, cvss_version: '3.1',
      msrc_severity: 'Important', impact: 'Elevation of Privilege', published_at: '2026-11-11T08:00:00Z',
      first_seen_at: '2026-12-07T06:00:00Z', exploited: true, publicly_disclosed: false, is_kev: true,
      kev_date_added: '2026-12-05', kev_due_date: '2026-12-26', kev_ransomware: 'Known', has_patch: true,
      patches: [{ kb: 'KB5132043', url: 'https://catalog.example', fixed_build: '10.0.26100.9911', type: 'Security Update' }],
      sources: ['kev', 'msrc'],
      matches: [{ product_id: 1, product_name: 'Windows 11', confidence: 'confirmed', matched_versions: ['10.0.26100.4652'] }],
      best_confidence: 'confirmed',
      links: { nvd: 'https://nvd.nist.gov/x', msrc: 'https://msrc.microsoft.com/x' },
      triage: null,
    }
    const detail = {
      ...vuln, description: 'An EoP exists.', cvss_vector: 'CVSS:3.1/AV:L', cwes: ['CWE-416'], kev_required_action: 'Apply updates.',
      mitigations: '', references: [], last_modified_at: null, affected: [], history: [],
      matches: [{ ...vuln.matches[0], reasons: ['deployed 10.0.26100.4652 is below the fixed build 10.0.26100.9911 (KB5132043)'] }],
    }
    const fetchMock = serve((url, init) => {
      if (url.endsWith('/api/auth/me')) return [200, SESSION]
      if (url.includes('/api/products')) return [200, []]
      if (url.includes('/api/vulnerabilities/owners')) return [200, ['Anna']]
      if (url.endsWith('/assignment')) return [200, { cve_id: 'CVE-2026-1000', assignment: { ...JSON.parse(String(init?.body)), updated_at: '2026-12-09T08:00:00Z', updated_by: 'admin' } }]
      if (url.includes('/triage')) return [200, { cve_id: 'CVE-2026-1000', triage: { ...JSON.parse(String(init?.body)), updated_at: '2026-12-09T08:00:00Z', updated_by: 'admin' } }]
      if (url.includes('/api/vulnerabilities/CVE-2026-1000')) return [200, detail]
      if (url.includes('/api/vulnerabilities')) return [200, { items: [vuln], total: 1, page: 1, page_size: 25 }]
      return [404, {}]
    })
    const user = userEvent.setup()
    renderApp('/security')
    expect(await screen.findByText('CVE-2026-1000')).toBeInTheDocument()
    expect(screen.getByText('KEV')).toBeInTheDocument()
    expect(screen.getByText('KB5132043')).toBeInTheDocument()
    expect(screen.getByText('Confirmed')).toBeInTheDocument()
    await user.click(screen.getByText('Windows Kernel EoP'))
    expect(await screen.findByText(/below the fixed build 10.0.26100.9911/)).toBeInTheDocument()

    // the list shows open + in-progress CVEs by default
    const listCall = fetchMock.mock.calls.find(([u]) => String(u).includes('/api/vulnerabilities?'))!
    expect(String(listCall[0])).toContain('triage=open&triage=in_progress')
    expect(String(listCall[0])).toContain('focus=priority')

    // assign an owner and a ticket
    await user.type(screen.getByLabelText('Owner'), 'Anna')
    await user.type(screen.getByLabelText('Ticket (number or link)'), 'INC-7')
    await user.click(screen.getByRole('button', { name: 'Save owner and ticket' }))
    await vi.waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/assignment'))).toBe(true))
    const assign = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/assignment'))!
    expect(JSON.parse(String(assign[1]!.body))).toEqual({ owner: 'Anna', ticket: 'INC-7' })

    // record an assessment
    await user.selectOptions(screen.getByLabelText('Status'), 'patched')
    await user.type(screen.getByLabelText('Note (optional)'), 'KB5132043 deployed')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await vi.waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/triage'))).toBe(true))
    const put = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/triage'))!
    expect(put[1]!.method).toBe('PUT')
    expect(JSON.parse(String(put[1]!.body))).toEqual({ status: 'patched', note: 'KB5132043 deployed' })
  })
  it('configures Teams notifications in the settings', async () => {
    const state = {
      config: { teams: false, email: false, email_to: [], portal_url: '', news: true, vulnerabilities: true, incidents: 'dach' },
      available: { teams: true, email: false },
      active: [],
      last: null,
    }
    const fetchMock = serve((url, init) => {
      if (url.endsWith('/api/auth/me')) return [200, SESSION]
      if (url.endsWith('/api/notifications') && init?.method === 'PUT') {
        const config = JSON.parse(String(init.body))
        return [200, { ...state, config, active: config.teams ? ['teams'] : [] }]
      }
      if (url.endsWith('/api/notifications')) return [200, state]
      if (url.includes('/api/system/status')) return [404, {}]
      if (url.includes('/api/dashboard')) return [200, DASHBOARD]
      return [404, {}]
    })
    const user = userEvent.setup()
    renderApp('/settings')
    expect(await screen.findByText('Microsoft Teams')).toBeInTheDocument()
    expect(screen.getByRole('switch', { name: 'Send to Email' })).toBeDisabled() // SMTP not configured
    await user.click(screen.getByRole('switch', { name: 'Send to Microsoft Teams' }))
    await user.type(screen.getByLabelText('Portal address for links (optional)'), 'http://10.0.0.5:8000')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Active: Teams')).toBeInTheDocument()
    const put = fetchMock.mock.calls.find(([u, i]) => String(u).endsWith('/api/notifications') && i?.method === 'PUT')!
    expect(JSON.parse(String(put[1]!.body))).toMatchObject({ teams: true, portal_url: 'http://10.0.0.5:8000', incidents: 'dach' })
  })
})
