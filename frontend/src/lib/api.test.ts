import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, api, setCsrfToken } from './api'

function mockFetch(status: number, body: unknown) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    new Response(body === null ? null : JSON.stringify(body), {
      status,
      headers: body === null ? {} : { 'content-type': 'application/json' },
    }),
  )
}

describe('api client', () => {
  beforeEach(() => setCsrfToken(null))

  it('sends the CSRF token only on state-changing requests', async () => {
    setCsrfToken('tok-123')
    const f = mockFetch(200, { ok: true })
    await api('/api/x')
    await api('/api/y', { json: { a: 1 } })
    const getHeaders = f.mock.calls[0]![1]!.headers as Headers
    const postHeaders = f.mock.calls[1]![1]!.headers as Headers
    expect(getHeaders.get('X-CSRF-Token')).toBeNull()
    expect(postHeaders.get('X-CSRF-Token')).toBe('tok-123')
    expect(f.mock.calls[1]![1]!.method).toBe('POST')
    expect(f.mock.calls[1]![1]!.credentials).toBe('same-origin')
  })

  it('raises ApiError with the server message', async () => {
    mockFetch(401, { detail: 'Invalid username or password' })
    await expect(api('/api/auth/login', { json: {} })).rejects.toEqual(new ApiError(401, 'Invalid username or password'))
  })

  it('handles 204 without a body', async () => {
    mockFetch(204, null)
    await expect(api('/api/auth/logout', { method: 'POST' })).resolves.toBeUndefined()
  })
})
