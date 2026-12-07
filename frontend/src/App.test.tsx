import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { describe, expect, it, vi } from 'vitest'
import { App } from './App'
import { AuthProvider } from './lib/auth'

type Handler = (url: string, init?: RequestInit) => [number, unknown]

function serve(handler: Handler) {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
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

const STATUS = {
  version: '0.1.0',
  environment: 'production',
  server_time: '2026-12-07T10:00:00Z',
  timezone: 'Europe/Zurich',
  database: { ok: true, schema_revision: 'abc123' },
  worker: { online: true, leader: { hostname: 'worker-1' }, last_seen_at: new Date().toISOString(), workers: [] },
}

describe('App', () => {
  it('redirects to the login page when not signed in', async () => {
    serve(() => [401, { detail: 'Not authenticated' }])
    renderApp('/')
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument()
  })

  it('shows the server error for bad credentials and then signs in', async () => {
    let attempts = 0
    serve((url) => {
      if (url.endsWith('/api/auth/me')) return [401, { detail: 'Not authenticated' }]
      if (url.endsWith('/api/auth/login')) {
        attempts += 1
        return attempts === 1
          ? [401, { detail: 'Invalid username or password' }]
          : [200, { user: { id: 1, username: 'admin', role: 'admin' }, csrf_token: 't' }]
      }
      if (url.endsWith('/api/system/status')) return [200, STATUS]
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
    expect(await screen.findByRole('heading', { name: 'System status' })).toBeInTheDocument()
    expect(await screen.findByText('abc123')).toBeInTheDocument()
    expect(screen.getByText('Online')).toBeInTheDocument()
  })
})
