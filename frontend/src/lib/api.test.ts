import { describe, expect, it, vi } from 'vitest'
import { ApiError, api } from './api'

function mockFetch(status: number, body: unknown) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    new Response(body === null ? null : JSON.stringify(body), {
      status,
      headers: body === null ? {} : { 'content-type': 'application/json' },
    }),
  )
}

describe('api client', () => {
  it('marks every request as coming from the portal (other websites cannot set this header)', async () => {
    const f = mockFetch(200, { ok: true })
    await api('/api/x')
    await api('/api/y', { json: { a: 1 } })
    const getHeaders = f.mock.calls[0]![1]!.headers as Headers
    const postHeaders = f.mock.calls[1]![1]!.headers as Headers
    expect(getHeaders.get('X-Portal-Request')).toBe('1')
    expect(postHeaders.get('X-Portal-Request')).toBe('1')
    expect(postHeaders.get('Content-Type')).toBe('application/json')
    expect(f.mock.calls[1]![1]!.method).toBe('POST')
    expect(f.mock.calls[1]![1]!.credentials).toBe('same-origin')
  })

  it('raises ApiError with the server message', async () => {
    mockFetch(403, { detail: 'Missing X-Portal-Request header' })
    await expect(api('/api/sources', { json: {} })).rejects.toEqual(new ApiError(403, 'Missing X-Portal-Request header'))
  })

  it('handles 204 without a body', async () => {
    mockFetch(204, null)
    await expect(api('/api/saved-views/1', { method: 'DELETE' })).resolves.toBeUndefined()
  })
})
