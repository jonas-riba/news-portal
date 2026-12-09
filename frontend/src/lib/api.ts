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
  kind: 'rss' | 'learn_whatsnew' | 'hibp' | 'ransomware_live'
  section: 'news' | 'incidents'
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
  vulnerabilities: {
    new_today: number
    new_7d: number
    critical_30d: number
    exploited: number
    exploited_unconfirmed: number
    in_progress: number
    latest_exploited: { cve_id: string; title: string; severity: Severity; cvss_score: number | null; is_kev: boolean; kev_due_date: string | null }[]
  }
  latest_important: {
    id: number
    title: string
    url: string
    source_name: string
    importance: Importance
    published_at: string | null
    categories: string[]
  }[]
  incidents: { last_7d: number; ransomware_7d: number; dach_7d: number; latest: Incident[] }
  collection: {
    last_success: CollectionRun | null
    last_run: CollectionRun | null
    failing_sources: number
    next_scheduled_at: string
    schedule: string
    worker: SystemStatus['worker']
  }
}

// ---- vulnerabilities & products -----------------------------------------------------------------
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'none' | 'unknown'
export type Confidence = 'confirmed' | 'potential' | 'unconfirmed'

export interface VulnMatch {
  product_id: number
  product_name: string
  confidence: Confidence
  matched_versions: string[]
  reasons?: string[] | null
}

export interface Patch {
  kb: string | null
  url: string | null
  fixed_build: string | null
  type: string
}

export interface Vulnerability {
  cve_id: string
  title: string
  severity: Severity
  cvss_score: number | null
  cvss_version: string | null
  msrc_severity: string | null
  impact: string | null
  published_at: string | null
  first_seen_at: string
  exploited: boolean
  publicly_disclosed: boolean
  is_kev: boolean
  kev_date_added: string | null
  kev_due_date: string | null
  kev_ransomware: string | null
  has_patch: boolean
  patches: Patch[]
  sources: string[]
  matches: VulnMatch[]
  best_confidence: Confidence | null
  links: Record<string, string>
  triage: Triage | null
}

export interface VulnPage {
  items: Vulnerability[]
  total: number
  page: number
  page_size: number
}

export interface VulnDetail extends Vulnerability {
  description: string
  cvss_vector: string | null
  cwes: string[]
  kev_required_action: string | null
  mitigations: string
  references: { url: string; source?: string; tags?: string[] }[]
  last_modified_at: string | null
  affected: {
    source: string
    cpe: string | null
    product: string | null
    versions: Record<string, string>
    fixed_build: string | null
    kb_articles: string[]
  }[]
  history: { changed_at: string; source: string; changes: Record<string, unknown> }[]
}

export interface Product {
  id: number
  name: string
  vendor: string
  aliases: string[]
  cpe_patterns: string[]
  msrc_product_patterns: string[]
  deployed_versions: string[]
  is_cloud_service: boolean
  enabled: boolean
  notes: string
  seeded: boolean
  updated_at: string
  match_counts: Partial<Record<Confidence, number>>
}

// ---- cyberattacks ------------------------------------------------------------------------------
export type IncidentKind = 'breach' | 'ransomware' | 'attack'
export type IncidentVerification = 'verified' | 'claimed' | 'reported' | 'unverified'

export interface Incident {
  id: number
  kind: IncidentKind
  verification: IncidentVerification
  organisation: string | null
  domain: string | null
  title: string
  summary: string
  url: string
  occurred_at: string | null
  disclosed_at: string
  country: string | null
  sector: string | null
  threat_actor: string | null
  records_affected: number | null
  data_classes: string[]
  tags: string[]
  source_key: string
  source_name: string
}

export interface IncidentPage {
  items: Incident[]
  total: number
  page: number
  page_size: number
}

export interface IncidentFacets {
  kinds: { key: string; count: number }[]
  verification: { key: string; count: number }[]
  countries: { key: string; count: number }[]
  sectors: { key: string; count: number }[]
  actors: { key: string; count: number }[]
}

export type TriageStatus = 'open' | 'in_progress' | 'patched' | 'not_affected' | 'risk_accepted'

export interface Triage {
  status: Exclude<TriageStatus, 'open'>
  note: string
  updated_at: string
  updated_by: string | null
}

export interface NotificationConfig {
  teams: boolean
  email: boolean
  email_to: string[]
  portal_url: string
  news: boolean
  vulnerabilities: boolean
  incidents: 'dach' | 'all' | 'off'
}

export interface NotificationState {
  config: NotificationConfig
  available: { teams: boolean; email: boolean }
  active: string[]
  last: { at: string; since: string; headline: string; channels: Record<string, string>; skipped?: string } | null
}

export interface NotificationPreview {
  since: string
  until: string
  headline: string
  empty: boolean
  news: { title: string }[]
  vulnerabilities: { cve_id: string }[]
  incidents: { title: string }[]
  more: Record<string, number>
}
