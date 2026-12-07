/**
 * Minimal API client. Same-origin, cookie session; the CSRF token from the session is sent
 * as X-CSRF-Token on every state-changing request.
 */

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
  }
}

let csrfToken: string | null = null
export const setCsrfToken = (token: string | null) => {
  csrfToken = token
}

const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export async function api<T>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const { json, ...rest } = init
  const method = (rest.method ?? (json !== undefined ? 'POST' : 'GET')).toUpperCase()
  const headers = new Headers(rest.headers)
  headers.set('Accept', 'application/json')
  if (json !== undefined) headers.set('Content-Type', 'application/json')
  if (UNSAFE.has(method) && csrfToken) headers.set('X-CSRF-Token', csrfToken)
  const res = await fetch(path, {
    ...rest,
    method,
    headers,
    credentials: 'same-origin',
    body: json !== undefined ? JSON.stringify(json) : rest.body,
  })
  if (res.status === 204) return undefined as T
  const body = res.headers.get('content-type')?.includes('application/json') ? await res.json() : null
  if (!res.ok) {
    const detail = body && typeof body.detail === 'string' ? body.detail : `Request failed (${res.status})`
    throw new ApiError(res.status, detail)
  }
  return body as T
}

export interface User {
  id: number
  username: string
  role: string
}

export interface SessionInfo {
  user: User
  csrf_token: string
}

export interface WorkerInfo {
  worker_id: string
  hostname: string
  version: string
  started_at: string
  last_seen_at: string
  is_leader: boolean
  online: boolean
}

export interface SystemStatus {
  version: string
  environment: string
  server_time: string
  timezone: string
  database: { ok: boolean; schema_revision: string | null }
  worker: { online: boolean; leader: WorkerInfo | null; last_seen_at: string | null; workers: WorkerInfo[] }
}
