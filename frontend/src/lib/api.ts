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

// ---- news -------------------------------------------------------------------------------------
export type Importance = 'critical' | 'high' | 'normal' | 'low'

export interface Article {
  id: number
  title: string
  url: string
  source_key: string
  source_name: string
  published_at: string | null
  collected_at: string
  content_changed_at: string | null
  summary: string
  categories: string[]
  categorisation_confidence: number
  relevance_score: number
  importance: Importance
  also_seen_in: { source: string; url: string }[]
  is_read: boolean
  is_bookmarked: boolean
}

export interface NewsPage {
  items: Article[]
  total: number
  page: number
  page_size: number
}

export interface Facets {
  categories: { key: string; label: string; count: number }[]
  sources: { key: string; label: string; count: number }[]
  importance: Importance[]
}

// ---- sources & collection ---------------------------------------------------------------------
export interface Source {
  id: number
  key: string
  name: string
  kind: 'rss' | 'learn_whatsnew'
  url: string
  enabled: boolean
  default_categories: string[]
  fetch_config: Record<string, unknown>
  last_success_at: string | null
  last_error: string | null
  last_error_at: string | null
  last_item_count: number | null
  article_count: number
  seeded: boolean
}

export type RunStatus = 'queued' | 'running' | 'succeeded' | 'partial' | 'failed' | 'interrupted'

export interface RunStep {
  id: number
  step: string
  target: string | null
  status: 'running' | 'succeeded' | 'failed' | 'skipped'
  started_at: string
  finished_at: string | null
  items_seen: number
  items_new: number
  items_updated: number
  items_duplicate: number
  error: string | null
}

export interface CollectionRun {
  id: number
  trigger: 'scheduled' | 'manual' | 'catch-up'
  status: RunStatus
  queued_at: string
  started_at: string | null
  finished_at: string | null
  stats: { news?: Record<string, number> }
  error_summary: string | null
  steps?: RunStep[] | null
}

export interface Dashboard {
  news: { new_today: number; unread: number; important_unread: number }
  vulnerabilities: null | Record<string, number>
  latest_important: {
    id: number
    title: string
    url: string
    source_name: string
    importance: Importance
    published_at: string | null
    categories: string[]
  }[]
  collection: {
    last_success: CollectionRun | null
    last_run: CollectionRun | null
    failing_sources: number
    next_scheduled_at: string
    schedule: string
    worker: SystemStatus['worker']
  }
}
