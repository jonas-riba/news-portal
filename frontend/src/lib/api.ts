/**
 * Minimal API client, same-origin. The portal has no sign-in (access is secured by the proxy in front
 * of it). Every request carries X-Portal-Request: other websites cannot send that header, so they
 * cannot make changes through a visitor's browser (see backend app/api/deps.py).
 */

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
  }
}

export async function api<T>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const { json, ...rest } = init
  const method = (rest.method ?? (json !== undefined ? 'POST' : 'GET')).toUpperCase()
  const headers = new Headers(rest.headers)
  headers.set('Accept', 'application/json')
  if (json !== undefined) headers.set('Content-Type', 'application/json')
  headers.set('X-Portal-Request', '1')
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
  backup: BackupStatus
  database_size: number | null
}

export interface BackupStatus {
  recorded: boolean
  stale: boolean | null
  max_age_hours: number
  at?: string
  file?: string
  size?: number | null
  age_hours?: number
}

export interface RetentionPolicy {
  enabled: boolean
  articles_days: number
  incidents_days: number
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
  /** Optional Claude summary (AI_SUMMARIES) — always shown labelled as AI-generated. */
  ai_summary?: string | null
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
  health: SourceHealth
}

export interface SourceHealth {
  state: 'ok' | 'failing' | 'broken' | 'quiet' | 'pending' | 'disabled'
  days: number | null
  advice: string | null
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
    overdue: number | null
    due_7d: number | null
    high_epss: number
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
  tenant?: TenantSummary | null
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
  epss_score: number | null
  epss_percentile: number | null
  msrc_release: string | null
  /** Remediation deadline (YYYY-MM-DD) while open / in progress; null when decided or SLAs are off. */
  due_date: string | null
  has_patch: boolean
  patches: Patch[]
  sources: string[]
  matches: VulnMatch[]
  best_confidence: Confidence | null
  links: Record<string, string>
  triage: Triage | null
  /** Who handles it and the ticket (independent of the triage status). */
  assignment: Assignment | null
  /** Devices Microsoft Defender reports as exposed (null when no Defender data for this CVE). */
  devices_exposed?: number | null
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
  defender: DefenderExposure | null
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
  version_source: 'manual' | 'intune'
  intune_patterns: string[]
  version_devices: Record<string, number>
  versions_synced_at: string | null
  /** "Kept current": updates installed within this many days; null = off */
  update_window_days: number | null
}

export interface VersionHint {
  line: string
  latest_fixed: string
  kb_articles?: string[]
  release?: string | null
  published_at?: string | null
  products?: string[]
  example_cve?: string
  cves?: number
}

export interface VersionHints {
  msrc: VersionHint[]
  nvd: VersionHint[]
  deployed_by_line: Record<string, string[]>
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
  /** The same incident reported by other sources. */
  also_reported: AlsoReported[]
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

export interface Assignment {
  owner: string
  ticket: string
  updated_at: string
}

export interface AlsoReported {
  source_name: string
  verification: string
  title: string
  url: string
  disclosed_at: string
}

export interface Triage {
  status: Exclude<TriageStatus, 'open'>
  note: string
  updated_at: string
}

export interface NotificationConfig {
  teams: boolean
  email: boolean
  email_to: string[]
  portal_url: string
  news: boolean
  vulnerabilities: boolean
  incidents: 'dach' | 'all' | 'off'
  /** Microsoft 365 tenant section (new incidents, important Message center posts) — only when the tenant is connected. */
  tenant: boolean
  weekly: boolean
  /** 0 = Monday … 6 = Sunday */
  weekly_day: number
}

export interface NotificationState {
  config: NotificationConfig
  available: { teams: boolean; email: boolean }
  active: string[]
  last: { at: string; since: string; headline: string; channels: Record<string, string>; skipped?: string } | null
  weekly_last?: { at: string; week: string; channels: Record<string, string> } | null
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

export interface SlaPolicy {
  enabled: boolean
  exploited: number
  critical: number
  high: number
  medium: number
  low: number
  use_kev_due_date: boolean
}

// ---- Patch Tuesday -----------------------------------------------------------------------------
export interface PatchRelease {
  release: string
  total: number
  relevant: number
  exploited: number
  released_at: string | null
  products: number
  rolled_out: number
}

export interface Rollout {
  done_at: string
  note: string
}

export interface PatchReleaseDetail {
  release: string
  released_at: string | null
  totals: { cves: number; critical: number; exploited: number; publicly_disclosed: number }
  relevant: { cves: number; open: number; in_progress: number; handled: number; exploited: number; critical: number }
  products: {
    product_id: number
    product_name: string
    cves: number
    critical: number
    exploited: number
    max_severity: Severity
    handled: number
    in_progress: number
    open: number
    confirmed: boolean
    kb_articles: string[]
    fixed_builds: string[]
    rollout: Rollout | null
  }[]
  checklist: { products: number; rolled_out: number }
  vulnerabilities: {
    cve_id: string
    title: string
    severity: Severity
    cvss_score: number | null
    exploited: boolean
    is_kev: boolean
    publicly_disclosed: boolean
    epss_score: number | null
    triage: TriageStatus
    products: string[]
  }[]
}

export type TenantKind = 'issue' | 'message'

export interface TenantItem {
  id: number
  kind: TenantKind
  external_id: string
  title: string
  services: string[]
  category: string | null
  severity: string | null
  status: string | null
  feature: string | null
  is_major_change: boolean
  is_resolved: boolean
  action_required_by: string | null
  start_at: string | null
  end_at: string | null
  last_modified_at: string | null
  first_seen_at: string
  summary: string
  tags: string[]
  body_text?: string
}

export interface TenantPage {
  items: TenantItem[]
  total: number
  page: number
  page_size: number
}

export interface TenantFacets {
  services: { key: string; count: number }[]
  categories: { key: string; count: number }[]
}

export interface TenantSwitches {
  service_health: boolean
  message_center: boolean
  intune_versions: boolean
  defender: boolean
}

export interface TenantSummary {
  has_data: boolean
  active_incidents: number
  active_advisories: number
  action_required_30d: number
  major_changes_30d: number
  exposed_cves: number
}

export interface TenantStatus {
  configured: boolean
  tenant_id: string | null
  client_id: string | null
  switches: TenantSwitches
  intune_products: number
  defender_synced_at: string | null
  summary: TenantSummary
}

export interface DefenderExposure {
  devices: number
  /** Defender's software entries for this CVE (e.g. name "windows_11"), most devices first. */
  products: { name: string; vendor: string; versions: string[]; devices: number }[]
  fixing_kbs: string[]
  updated_at: string
}

// ---- insights: trends, weekly report, saved views, AI ------------------------------------------------
export interface TrendSnapshot {
  day: string
  open: number
  critical_open: number
  exploited_open: number
  overdue: number | null
  high_epss: number
  in_progress: number
  handled: number
  tenant_incidents?: number
  exposed_cves?: number
}

export interface TrendPeriod {
  /** first day of the week (Monday) or month */
  period: string
  partial: boolean
  new_relevant: number
  decided: number
  incidents: number
  incidents_dach: number
}

export interface Trends {
  days: number
  from: string
  to: string
  bucket: 'week' | 'month'
  daily: TrendSnapshot[]
  periods: TrendPeriod[]
  first_snapshot: string | null
}

export interface ReportCve {
  cve_id: string
  title: string
  severity: Severity
  cvss_score: number | null
  exploited: boolean
  is_kev: boolean
  epss_score: number | null
  due_date: string | null
  triage: TriageStatus
  products: string[]
}

export interface WeeklyReport {
  from: string
  to: string
  days: number
  generated_at: string
  current: boolean
  sla_enabled: boolean
  highlights: string[]
  vulnerabilities: {
    new_relevant: number
    new_by_severity: Partial<Record<Severity, number>>
    new_exploited: number
    decided: Record<'patched' | 'not_affected' | 'risk_accepted', number>
    now: Omit<TrendSnapshot, 'day'> | null
    before: Omit<TrendSnapshot, 'day'> | null
    before_day: string | null
    due_7d: number | null
    top_open: ReportCve[]
  }
  patch_tuesday: { release: string; relevant: number; exploited: number; handled: number; in_progress: number } | null
  incidents: {
    total: number
    ransomware: number
    breaches: number
    dach: number
    dach_list: { title: string; country: string; kind: IncidentKind; verification: string; disclosed_at: string; url: string }[]
  }
  tenant: {
    new_incidents: number
    active_incidents: number
    major_changes: number
    action_required: { external_id: string; title: string; action_required_by: string }[]
  } | null
  news: { title: string; url: string; source: string; importance: Importance; summary: string; ai_summary: string | null }[]
  operations: { runs: number; failed: number; partial: number; backup: BackupStatus }
}

export type SavedViewPage = 'news' | 'security' | 'cyberattacks' | 'tenant'

export interface SavedView {
  id: number
  page: SavedViewPage
  name: string
  query: string
  created_at: string
}

export interface AiState {
  configured: boolean
  model: string
  per_run: number
  news_summaries: boolean
  summarised: number
}

// --- daily use: attention list, global search -------------------------------------------------

export interface AttentionItem {
  key: string
  level: 'critical' | 'warning' | 'info'
  title: string
  detail: string
  count: number | null
  href: string
}

export interface Attention {
  items: AttentionItem[]
  badges: { security: number; tenant: number; news: number; services: number }
  tenant_configured: boolean
}

export interface SearchResults {
  q: string
  cves: { cve_id: string; title: string; severity: Severity; exploited: boolean; relevant: boolean; published_at: string | null }[]
  news: { id: number; title: string; url: string; source_name: string; importance: Importance; published_at: string | null }[]
  incidents: { id: number; title: string; organisation: string | null; country: string | null; kind: string; url: string; disclosed_at: string }[]
  tenant: { id: number; kind: 'issue' | 'message'; external_id: string; title: string; is_resolved: boolean }[]
  products: { id: number; name: string; enabled: boolean }[]
}

// --- outside services: public status pages, portal-measured uptime -----------------------------

export type ServiceState = 'operational' | 'maintenance' | 'degraded' | 'partial_outage' | 'major_outage' | 'unknown'

export interface ServiceDay {
  date: string
  uptime: number | null
  worst: ServiceState | null
  down_minutes: number
  degraded_minutes: number
  maintenance_minutes: number
  unknown_minutes: number
}

export interface ServiceComponentStatus {
  id: number
  name: string
  group: string | null
  status: ServiceState
  note: string | null
  status_since: string
  last_checked_at: string
  measured_since: string
  uptime: { '24h': number | null; '7d': number | null; '30d': number | null; '90d': number | null }
  days: ServiceDay[]
}

export interface ServiceIncident {
  title: string
  status: string | null
  impact: string | null
  url: string | null
  started_at: string | null
  updated_at: string | null
  ongoing: boolean
  detail: string | null
}

export interface ServiceProviderStatus {
  key: string
  name: string
  page_url: string
  status: ServiceState
  unknown_components: number
  last_checked_at: string | null
  last_success_at: string | null
  error: string | null
  incidents: ServiceIncident[]
  components: ServiceComponentStatus[]
}

export interface ServiceStatusOverview {
  generated_at: string
  enabled: boolean
  interval_minutes: number
  providers: ServiceProviderStatus[]
}

// --- applying updates from the web interface (standalone VM) -------------------------------------

export interface UpdaterCommit {
  sha: string
  subject: string
  date: string | null
}

export type UpdaterStatus =
  | { configured: false }
  | {
      configured: true
      installed: boolean
      state: 'idle' | 'checking' | 'updating'
      requested: ('update' | 'check')[]
      checked_at: string | null
      check_stale: boolean
      check_error: string | null
      branch: string
      current: UpdaterCommit | null
      pending: UpdaterCommit[]
      pending_count: number
      last_update: {
        started_at: string | null
        finished_at: string | null
        result: 'running' | 'succeeded' | 'failed' | null
        from: string | null
        to: string | null
        message: string | null
      } | null
      log: string | null
    }
