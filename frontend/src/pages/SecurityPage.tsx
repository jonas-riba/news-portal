import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ExternalLink, RefreshCw, Search, Ticket, UserRound, X } from 'lucide-react'
import { type FormEvent, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { EmptyState, PageHeader, Select } from '@/components/common'
import { ConfidenceBadge, DevicesBadge, DueBadge, EpssBadge, ExploitBadges, HIGH_EPSS, SeverityBadge, TRIAGE, TriageBadge } from '@/components/vuln'
import { ExportButton } from '@/components/ExportButton'
import { SavedViews } from '@/components/SavedViews'
import { TimeRangeFilter } from '@/components/TimeRangeFilter'
import { withRange } from '@/lib/timeRange'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/form'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/overlay'
import { ApiError, api, type Assignment, isAdmin, type Product, type TriageStatus, type VulnDetail, type VulnPage } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useAttention } from '@/components/Attention'
import { cn, formatDateTime, safeHref } from '@/lib/utils'

const PAGE_SIZE = 25
const TRIAGE_ORDER: TriageStatus[] = ['open', 'in_progress', 'patched', 'not_affected', 'risk_accepted']
const DEFAULT_TRIAGE: TriageStatus[] = ['open', 'in_progress']
/** The plain page opens in the priority view. Links that carry filters (from the dashboard, digests, saved
 *  views made before the view existed) and searches show all matches, as they always did. */
function effectiveFocus(params: URLSearchParams): 'priority' | 'all' {
  if (params.get('q')) return 'all'
  const f = params.get('focus')
  if (f === 'priority' || f === 'all') return f
  const filtered = [...params.keys()].some((k) => k !== 'page' && k !== 'cve')
  return filtered ? 'all' : 'priority'
}

function useInvalidateVulns() {
  const qc = useQueryClient()
  return () => {
    void qc.invalidateQueries({ queryKey: ['vulnerabilities'] })
    void qc.invalidateQueries({ queryKey: ['vulnerability'] })
    void qc.invalidateQueries({ queryKey: ['dashboard'] })
    void qc.invalidateQueries({ queryKey: ['vuln-owners'] })
  }
}

/** Owner names already in use, offered as suggestions (one shared <datalist>). */
function OwnerSuggestions() {
  const q = useQuery({ queryKey: ['vuln-owners'], queryFn: () => api<string[]>('/api/vulnerabilities/owners'), staleTime: 60_000 })
  return (
    <datalist id="vuln-owner-names">
      {q.data?.map((o) => (
        <option key={o} value={o} />
      ))}
    </datalist>
  )
}

/** A ticket reference; shown as a link when it is a web address. */
function TicketRef({ ticket }: { ticket: string }) {
  const href = /^https?:\/\//i.test(ticket) ? safeHref(ticket) : undefined
  return href ? (
    <a href={href} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-primary hover:underline">
      <Ticket className="size-3.5" /> {ticket.replace(/^https?:\/\//i, '').slice(0, 60)}
    </a>
  ) : (
    <span className="inline-flex items-center gap-1">
      <Ticket className="size-3.5" /> {ticket}
    </span>
  )
}

function AssignmentEditor({ cve, current }: { cve: string; current: Assignment | null }) {
  const invalidate = useInvalidateVulns()
  const { user } = useAuth()
  const [owner, setOwner] = useState(current?.owner ?? '')
  const [ticket, setTicket] = useState(current?.ticket ?? '')
  const save = useMutation({
    mutationFn: () => api(`/api/vulnerabilities/${cve}/assignment`, { method: 'PUT', json: { owner, ticket } }),
    onSuccess: invalidate,
  })
  const dirty = owner.trim() !== (current?.owner ?? '') || ticket.trim() !== (current?.ticket ?? '')
  const me = user?.display_name || user?.username || ''
  return (
    <section className="grid gap-2 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <h4 className="font-medium">Owner &amp; ticket</h4>
        {current && (
          <span className="text-xs text-muted-foreground">
            {current.updated_by ?? 'system'} · {formatDateTime(current.updated_at)}
          </span>
        )}
      </div>
      <div className="flex flex-wrap items-end gap-2">
        <div className="grid min-w-40 flex-1 gap-1">
          <Label htmlFor="assign-owner" className="text-xs">
            Owner
          </Label>
          <div className="flex gap-1">
            <Input id="assign-owner" list="vuln-owner-names" placeholder="Who handles it" value={owner} onChange={(e) => setOwner(e.target.value)} maxLength={100} />
            {me && owner.trim() !== me && (
              <Button type="button" variant="outline" size="sm" onClick={() => setOwner(me)} title="Assign to yourself">
                Me
              </Button>
            )}
          </div>
        </div>
        <div className="grid min-w-48 flex-1 gap-1">
          <Label htmlFor="assign-ticket" className="text-xs">
            Ticket (number or link)
          </Label>
          <Input id="assign-ticket" placeholder="e.g. INC-1042 or https://…" value={ticket} onChange={(e) => setTicket(e.target.value)} maxLength={300} />
        </div>
        <Button size="sm" aria-label="Save owner and ticket" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>
          {save.isPending ? 'Saving…' : 'Save'}
        </Button>
      </div>
      {current?.ticket && (
        <div className="text-xs">
          <TicketRef ticket={current.ticket} />
        </div>
      )}
      {save.isError && <Alert>{save.error instanceof ApiError ? save.error.message : 'Could not save.'}</Alert>}
    </section>
  )
}

function TriageEditor({ cve, current }: { cve: string; current: VulnDetail['triage'] }) {
  const invalidate = useInvalidateVulns()
  const [status, setStatus] = useState<TriageStatus>(current?.status ?? 'open')
  const [note, setNote] = useState(current?.note ?? '')
  const save = useMutation({
    mutationFn: () => api(`/api/vulnerabilities/${cve}/triage`, { method: 'PUT', json: { status, note } }),
    onSuccess: invalidate,
  })
  const dirty = status !== (current?.status ?? 'open') || note !== (current?.note ?? '')
  return (
    <section className="grid gap-2 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <h4 className="font-medium">Your assessment</h4>
        <TriageBadge triage={current} />
        {current && (
          <span className="text-xs text-muted-foreground">
            {current.updated_by ?? 'system'} · {formatDateTime(current.updated_at)}
          </span>
        )}
      </div>
      <div className="flex flex-wrap items-end gap-2">
        <div className="grid gap-1">
          <Label htmlFor="triage-status" className="text-xs">
            Status
          </Label>
          <Select id="triage-status" value={status} onChange={(e) => setStatus(e.target.value as TriageStatus)}>
            {TRIAGE_ORDER.map((t) => (
              <option key={t} value={t}>
                {TRIAGE[t].label}
              </option>
            ))}
          </Select>
        </div>
        <div className="grid min-w-48 flex-1 gap-1">
          <Label htmlFor="triage-note" className="text-xs">
            Note (optional)
          </Label>
          <Input id="triage-note" placeholder="e.g. KB5070000 deployed via Intune ring 2" value={note} onChange={(e) => setNote(e.target.value)} disabled={status === 'open'} />
        </div>
        <Button size="sm" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>
          {save.isPending ? 'Saving…' : 'Save'}
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">{TRIAGE[status].help}</p>
      {save.isError && <Alert>{save.error instanceof ApiError ? save.error.message : 'Could not save.'}</Alert>}
    </section>
  )
}

function BulkBar({ selected, onDone }: { selected: string[]; onDone: () => void }) {
  const invalidate = useInvalidateVulns()
  const [status, setStatus] = useState<TriageStatus | ''>('')
  const [note, setNote] = useState('')
  const [owner, setOwner] = useState('')
  const apply = useMutation({
    mutationFn: async () => {
      if (status) await api('/api/vulnerabilities/triage', { json: { cve_ids: selected, status, note } })
      if (owner.trim()) await api('/api/vulnerabilities/assignment', { json: { cve_ids: selected, owner } })
    },
    onSuccess: () => {
      invalidate()
      setNote('')
      setOwner('')
      onDone()
    },
  })
  return (
    <Card className="sticky top-2 z-10 flex flex-wrap items-center gap-2 border-primary/40 p-3 shadow-md">
      <span className="text-sm font-medium">{selected.length} selected</span>
      <Select aria-label="New status" value={status} onChange={(e) => setStatus(e.target.value as TriageStatus | '')}>
        <option value="">Keep status</option>
        {TRIAGE_ORDER.map((t) => (
          <option key={t} value={t}>
            {TRIAGE[t].label}
          </option>
        ))}
      </Select>
      <Input aria-label="Note for selected" placeholder="Note (optional)" className="min-w-40 flex-1" value={note} onChange={(e) => setNote(e.target.value)} disabled={!status} />
      <Input aria-label="Owner for selected" list="vuln-owner-names" placeholder="Owner (optional)" className="min-w-32 flex-1" value={owner} onChange={(e) => setOwner(e.target.value)} maxLength={100} />
      <Button size="sm" disabled={apply.isPending || (!status && !owner.trim())} onClick={() => apply.mutate()}>
        Apply
      </Button>
      <Button size="sm" variant="ghost" onClick={onDone}>
        Cancel
      </Button>
      {apply.isError && <span className="text-sm text-destructive">{(apply.error as Error).message}</span>}
    </Card>
  )
}

function toggle(list: string[], v: string) {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v]
}

function Chip({ on, onClick, children }: { on: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onClick}
      className={cn('rounded-full border px-2.5 py-0.5 text-xs transition-colors', on ? 'border-primary bg-primary/12 text-primary' : 'hover:bg-accent')}
    >
      {children}
    </button>
  )
}

function VulnDetailDialog({ cve, onClose }: { cve: string; onClose: () => void }) {
  const { user } = useAuth()
  const q = useQuery({ queryKey: ['vulnerability', cve], queryFn: () => api<VulnDetail>(`/api/vulnerabilities/${cve}`) })
  const v = q.data
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[90dvh] max-w-3xl overflow-y-auto">
        <div className="grid gap-1 pr-6">
          <DialogTitle className="font-mono">{cve}</DialogTitle>
          <DialogDescription>{v?.title ?? 'Loading…'}</DialogDescription>
        </div>
        {q.isError && <Alert>{(q.error as Error).message}</Alert>}
        {v && (
          <div className="grid gap-4 text-sm">
            <div className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={v.severity} score={v.cvss_score} />
              {v.msrc_severity && <Badge variant="outline">MSRC: {v.msrc_severity}</Badge>}
              {v.impact && <Badge variant="outline">{v.impact}</Badge>}
              <ExploitBadges exploited={v.exploited} isKev={v.is_kev} disclosed={v.publicly_disclosed} />
              <EpssBadge score={v.epss_score} percentile={v.epss_percentile} />
              <DueBadge due={v.due_date} />
              <DevicesBadge count={v.defender?.devices} />
              {v.has_patch ? <Badge variant="success">Patch available</Badge> : <Badge variant="outline">No patch listed</Badge>}
            </div>
            {v.is_kev && (
              <Alert>
                Known exploited (CISA KEV) since {v.kev_date_added} — federal remediation due {v.kev_due_date}. Ransomware use: {v.kev_ransomware}.
                {v.kev_required_action && <div className="mt-1">Required action: {v.kev_required_action}</div>}
              </Alert>
            )}
            {isAdmin(user) ? (
              <>
                <TriageEditor key={v.triage?.updated_at ?? 'open'} cve={v.cve_id} current={v.triage} />
                <AssignmentEditor key={v.assignment?.updated_at ?? 'none'} cve={v.cve_id} current={v.assignment} />
              </>
            ) : (
              <div className="flex flex-wrap items-center gap-2 rounded-md border p-3">
                <span className="font-medium">Triage</span>
                <TriageBadge triage={v.triage} />
                {v.triage?.note && <span className="text-muted-foreground">{v.triage.note}</span>}
                {v.assignment?.owner && (
                  <span className="inline-flex items-center gap-1">
                    <UserRound className="size-3.5" /> {v.assignment.owner}
                  </span>
                )}
                {v.assignment?.ticket && <TicketRef ticket={v.assignment.ticket} />}
              </div>
            )}
            {v.defender && (
              <section className="rounded-md border p-3">
                <h4 className="mb-1 font-medium">On your devices (Microsoft Defender)</h4>
                <p className="text-xs">
                  {v.defender.devices} device{v.defender.devices === 1 ? '' : 's'} exposed
                  {v.defender.fixing_kbs.length > 0 && ` · fixed by ${v.defender.fixing_kbs.join(', ')}`}
                </p>
                {v.defender.products.length > 0 && (
                  <ul className="mt-1 grid gap-0.5 text-xs">
                    {v.defender.products.map((p) => (
                      <li key={`${p.vendor}/${p.name}`}>
                        <span className="font-mono">{p.name}</span>
                        {p.vendor && <span className="text-muted-foreground"> ({p.vendor})</span>} — {p.devices} device{p.devices === 1 ? '' : 's'}
                        {p.versions.length > 0 && <span className="text-muted-foreground"> · {p.versions.join(', ')}</span>}
                      </li>
                    ))}
                  </ul>
                )}
                <p className="mt-1 text-xs text-muted-foreground">As of {formatDateTime(v.defender.updated_at)}. Device names are not stored.</p>
              </section>
            )}
            {v.description && <p className="whitespace-pre-line text-muted-foreground">{v.description}</p>}
            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs">
              <dt className="text-muted-foreground">Published</dt>
              <dd>{formatDateTime(v.published_at)}</dd>
              <dt className="text-muted-foreground">Last modified</dt>
              <dd>{formatDateTime(v.last_modified_at)}</dd>
              {v.cvss_vector && (
                <>
                  <dt className="text-muted-foreground">CVSS {v.cvss_version}</dt>
                  <dd className="font-mono break-all">{v.cvss_vector}</dd>
                </>
              )}
              {v.cwes.length > 0 && (
                <>
                  <dt className="text-muted-foreground">Weakness</dt>
                  <dd>{v.cwes.join(', ')}</dd>
                </>
              )}
              {v.epss_score != null && (
                <>
                  <dt className="text-muted-foreground">EPSS</dt>
                  <dd>
                    {(v.epss_score * 100).toFixed(2)} % chance of exploitation activity in the next 30 days
                    {v.epss_percentile != null && ` · percentile ${(v.epss_percentile * 100).toFixed(1)}`}
                  </dd>
                </>
              )}
              {v.due_date && (
                <>
                  <dt className="text-muted-foreground">Remediation due</dt>
                  <dd>{v.due_date}</dd>
                </>
              )}
              {v.msrc_release && (
                <>
                  <dt className="text-muted-foreground">Microsoft release</dt>
                  <dd>
                    <Link className="text-primary hover:underline" to={`/patch-tuesday?release=${encodeURIComponent(v.msrc_release)}`} onClick={onClose}>
                      {v.msrc_release}
                    </Link>
                  </dd>
                </>
              )}
              <dt className="text-muted-foreground">Sources</dt>
              <dd>{v.sources.map((s) => s.toUpperCase()).join(', ')}</dd>
            </dl>

            <section>
              <h4 className="mb-1.5 font-medium">Your products</h4>
              {v.matches.length === 0 && <p className="text-muted-foreground">Not matched to the inventory.</p>}
              <ul className="grid gap-2">
                {v.matches.map((m) => (
                  <li key={m.product_id} className="rounded-md border p-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{m.product_name}</span>
                      <ConfidenceBadge value={m.confidence} />
                      {m.matched_versions.length > 0 && <span className="text-xs">affected: {m.matched_versions.join(', ')}</span>}
                    </div>
                    <ul className="mt-1 list-disc pl-5 text-xs text-muted-foreground">
                      {m.reasons?.map((r) => (
                        <li key={r}>{r}</li>
                      ))}
                    </ul>
                  </li>
                ))}
              </ul>
            </section>

            {v.patches.length > 0 && (
              <section>
                <h4 className="mb-1.5 font-medium">Patches</h4>
                <ul className="grid gap-1 text-xs">
                  {v.patches.map((p, i) => (
                    <li key={i}>
                      {p.url ? (
                        <a className="text-primary hover:underline" href={safeHref(p.url)} target="_blank" rel="noreferrer noopener">
                          {p.kb ?? p.type}
                        </a>
                      ) : (
                        (p.kb ?? p.type)
                      )}
                      {p.fixed_build && <span className="text-muted-foreground"> · fixed build {p.fixed_build}</span>}
                    </li>
                  ))}
                </ul>
              </section>
            )}
            {v.mitigations && (
              <section>
                <h4 className="mb-1.5 font-medium">Mitigations & workarounds</h4>
                <p className="whitespace-pre-line text-xs text-muted-foreground">{v.mitigations}</p>
              </section>
            )}

            <section>
              <h4 className="mb-1.5 font-medium">Affected products and versions ({v.affected.length})</h4>
              <div className="max-h-56 overflow-y-auto rounded-md border">
                <table className="w-full text-xs">
                  <tbody className="divide-y">
                    {v.affected.slice(0, 200).map((a, i) => (
                      <tr key={i} className="align-top">
                        <td className="px-2 py-1 text-muted-foreground uppercase">{a.source}</td>
                        <td className="px-2 py-1 break-all">{a.product ?? a.cpe}</td>
                        <td className="px-2 py-1">
                          {Object.entries(a.versions)
                            .map(([k, val]) => `${k.replace('version_', '').replace('_', ' ')} ${val}`)
                            .join(', ')}
                          {a.fixed_build && `fixed in ${a.fixed_build}`}
                          {a.kb_articles.length > 0 && ` (${a.kb_articles.join(', ')})`}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            {v.history.length > 0 && (
              <section>
                <h4 className="mb-1.5 font-medium">Change history</h4>
                <ul className="grid gap-1 text-xs">
                  {v.history.map((h, i) => (
                    <li key={i}>
                      <span className="text-muted-foreground">
                        {formatDateTime(h.changed_at)} · {h.source.toUpperCase()}:
                      </span>{' '}
                      {'created' in h.changes
                        ? 'first collected'
                        : Object.entries(h.changes as Record<string, { old: unknown; new: unknown } | string>)
                            .map(([f, c]) => (typeof c === 'object' && c ? `${f}: ${String(c.old)} → ${String(c.new)}` : `${f}: ${String(c)}`))
                            .join('; ')}
                    </li>
                  ))}
                </ul>
              </section>
            )}

            <section className="flex flex-wrap gap-3 text-xs">
              {Object.entries(v.links).map(([k, url]) => (
                <a key={k} href={safeHref(url)} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-primary hover:underline">
                  {k.toUpperCase()} advisory <ExternalLink className="size-3" />
                </a>
              ))}
            </section>
            {v.references.length > 0 && (
              <details className="text-xs">
                <summary className="cursor-pointer text-muted-foreground">References ({v.references.length})</summary>
                <ul className="mt-1 grid gap-0.5">
                  {v.references.map((r) => (
                    <li key={r.url} className="truncate">
                      <a className="text-primary hover:underline" href={safeHref(r.url)} target="_blank" rel="noreferrer noopener">
                        {r.url}
                      </a>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

export function SecurityPage() {
  const { user } = useAuth()
  const admin = isAdmin(user)
  const [params, setParams] = useSearchParams()
  const [search, setSearch] = useState(params.get('q') ?? '')
  // the open CVE is part of the URL, so a CVE can be linked and opened from search
  const open = params.get('cve')
  const setOpen = (cve: string | null) => {
    const next = new URLSearchParams(params)
    if (cve) next.set('cve', cve)
    else next.delete('cve')
    setParams(next, { replace: true })
  }
  const [selected, setSelected] = useState<string[]>([])
  useEffect(() => setSearch(params.get('q') ?? ''), [params])
  const set = (key: string, value: string | string[] | null) => {
    const next = new URLSearchParams(params)
    // keep the view the user is looking at when a filter is added (otherwise any filter means "all")
    if (key !== 'focus' && !next.has('focus')) next.set('focus', effectiveFocus(params))
    next.delete(key)
    if (Array.isArray(value)) value.forEach((v) => next.append(key, v))
    else if (value) next.set(key, value)
    next.delete('page')
    setParams(next, { replace: true })
  }
  const confidence = params.has('confidence') ? params.getAll('confidence') : ['confirmed', 'potential']
  const severity = params.getAll('severity')
  const triage = params.has('triage') ? params.getAll('triage') : DEFAULT_TRIAGE
  const focus = effectiveFocus(params)
  const page = Number(params.get('page') ?? '1')
  const tenantOn = useAttention().data?.tenant_configured ?? false

  const query = withRange(params, 'published_from', 'published_to')
  query.delete('cve')
  query.delete('confidence')
  confidence.forEach((c) => query.append('confidence', c))
  query.delete('triage')
  triage.forEach((t) => query.append('triage', t))
  query.set('focus', focus)
  query.set('page_size', String(PAGE_SIZE))
  const queryKey = query.toString()
  useEffect(() => setSelected([]), [queryKey])
  const vulns = useQuery({
    queryKey: ['vulnerabilities', query.toString()],
    queryFn: () => api<VulnPage>(`/api/vulnerabilities?${query.toString()}`),
    placeholderData: keepPreviousData,
  })
  const products = useQuery({ queryKey: ['products'], queryFn: () => api<Product[]>('/api/products') })

  function onSearch(e: FormEvent) {
    e.preventDefault()
    set('q', search.trim() || null)
  }

  const data = vulns.data
  const totalPages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1
  const anyFilter = [...params.keys()].some((k) => k !== 'page' && k !== 'cve' && k !== 'focus')

  return (
    <>
      <PageHeader
        title="Security & Vulnerabilities"
        description="CVEs from MSRC, NVD and CISA KEV that match your monitored products."
        actions={
          <>
            <SavedViews page="security" />
            <ExportButton path="/api/vulnerabilities/export.csv" query={query} />
          </>
        }
      />
      <OwnerSuggestions />
      <Card className="grid gap-3 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <div role="radiogroup" aria-label="Which matches" className="flex rounded-md border bg-background p-0.5">
            {(
              [
                ['priority', 'Priority', 'Exploited, critical or likely to be exploited soon (EPSS ≥ 10 %)'],
                ['all', 'All matches', 'Every vulnerability matched to your products'],
              ] as const
            ).map(([value, label, help]) => (
              <button
                key={value}
                type="button"
                role="radio"
                aria-checked={focus === value}
                title={help}
                disabled={!!params.get('q')}
                onClick={() => set('focus', value)}
                className={cn(
                  'rounded-[calc(var(--radius)-2px)] px-3 py-1 text-sm transition-colors',
                  focus === value ? 'bg-primary text-primary-foreground' : 'text-muted-foreground hover:text-foreground',
                )}
              >
                {label}
              </button>
            ))}
          </div>
          <span className="text-xs text-muted-foreground">
            {params.get('q')
              ? 'A search always covers all matches.'
              : focus === 'priority'
                ? 'Exploited, critical or likely to be exploited soon (EPSS ≥ 10 %).'
                : 'Every vulnerability matched to your products.'}
          </span>
        </div>
        <form onSubmit={onSearch} className="flex gap-2" role="search">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input aria-label="Search vulnerabilities" placeholder="CVE ID or title…" className="pl-8" value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
          <Button type="submit" variant="secondary">
            Search
          </Button>
        </form>
        <div className="flex flex-wrap items-center gap-2">
          <Select aria-label="Product" value={params.get('product_id') ?? ''} onChange={(e) => set('product_id', e.target.value || null)}>
            <option value="">All products</option>
            {products.data?.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </Select>
          <Select aria-label="Sort" value={params.get('sort') ?? 'risk'} onChange={(e) => set('sort', e.target.value === 'risk' ? null : e.target.value)}>
            <option value="risk">Highest risk first</option>
            <option value="newest">Newest first</option>
            <option value="cvss">Highest CVSS first</option>
            <option value="epss">Highest EPSS first</option>
            <option value="due">Due date (soonest first)</option>
          </Select>
          <Select aria-label="Deadline" value={params.get('due') ?? ''} onChange={(e) => set('due', e.target.value || null)}>
            <option value="">Any deadline</option>
            <option value="overdue">Overdue</option>
            <option value="week">Due within 7 days (incl. overdue)</option>
          </Select>
          <TimeRangeFilter fromKey="published_from" toKey="published_to" label="Published" />
          <Button variant={params.get('exploited') === 'true' ? 'default' : 'outline'} size="sm" onClick={() => set('exploited', params.get('exploited') === 'true' ? null : 'true')}>
            Exploited only
          </Button>
          <Button
            variant={params.get('min_epss') ? 'default' : 'outline'}
            size="sm"
            title="EPSS ≥ 10 %: likely to be exploited in the next 30 days"
            onClick={() => set('min_epss', params.get('min_epss') ? null : String(HIGH_EPSS))}
          >
            EPSS ≥ 10 %
          </Button>
          {tenantOn && (
            <Button
              variant={params.get('exposed') === 'true' ? 'default' : 'outline'}
              size="sm"
              title="CVEs Microsoft Defender reports on devices in your tenant"
              onClick={() => set('exposed', params.get('exposed') === 'true' ? null : 'true')}
            >
              On my devices
            </Button>
          )}
          <Button
            variant={params.get('mine') === 'true' ? 'default' : 'outline'}
            size="sm"
            title="Vulnerabilities whose owner is you (your user or display name)"
            onClick={() => set('mine', params.get('mine') === 'true' ? null : 'true')}
          >
            <UserRound /> My items
          </Button>
          {params.get('release') && (
            <Button variant="secondary" size="sm" onClick={() => set('release', null)} title="Remove release filter">
              Release {params.get('release')} <X />
            </Button>
          )}
          {anyFilter && (
            <Button variant="ghost" size="sm" onClick={() => setParams(new URLSearchParams(), { replace: true })}>
              <X /> Clear filters
            </Button>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5" aria-label="Status filter">
          <span className="mr-1 text-xs text-muted-foreground">Status</span>
          {TRIAGE_ORDER.map((t) => (
            <Chip key={t} on={triage.includes(t)} onClick={() => set('triage', toggle(triage, t))}>
              {TRIAGE[t].label}
            </Chip>
          ))}
        </div>
        <div className="flex flex-wrap gap-1.5" aria-label="Confidence and severity filters">
          {(['confirmed', 'potential', 'unconfirmed'] as const).map((c) => (
            <Chip key={c} on={confidence.includes(c)} onClick={() => set('confidence', toggle(confidence, c))}>
              {c}
            </Chip>
          ))}
          <span className="mx-1 w-px bg-border" />
          {(['critical', 'high', 'medium', 'low'] as const).map((s) => (
            <Chip key={s} on={severity.includes(s)} onClick={() => set('severity', toggle(severity, s))}>
              {s}
            </Chip>
          ))}
        </div>
      </Card>

      {vulns.isError && <Alert>Could not load vulnerabilities: {(vulns.error as Error).message}</Alert>}
      <div className="flex items-center justify-between text-sm text-muted-foreground">
        <span>{data ? `${data.total} vulnerabilit${data.total === 1 ? 'y' : 'ies'}` : 'Loading…'}</span>
        <span className="flex items-center gap-3">
          {admin && data && data.items.length > 0 && (
            <button
              type="button"
              className="text-primary hover:underline"
              onClick={() => setSelected(selected.length ? [] : data.items.map((v) => v.cve_id))}
            >
              {selected.length ? 'Clear selection' : 'Select page'}
            </button>
          )}
          {vulns.isFetching && <RefreshCw className="size-4 animate-spin" />}
        </span>
      </div>
      {admin && selected.length > 0 && <BulkBar selected={selected} onDone={() => setSelected([])} />}
      {data && data.items.length === 0 && (
        <EmptyState title="No matching vulnerabilities">
          {anyFilter ? 'Try other filters.' : 'Nothing matched yet — vulnerabilities are collected with every scheduled run (or “Run collection now”).'}
        </EmptyState>
      )}

      <div className="grid gap-2">
        {data?.items.map((v) => (
          <Card key={v.cve_id} className="flex items-stretch p-0">
            {admin && (
              <label className="flex cursor-pointer items-start py-4 pl-4">
                <input
                  type="checkbox"
                  className="mt-0.5 size-4 accent-primary"
                  aria-label={`Select ${v.cve_id}`}
                  checked={selected.includes(v.cve_id)}
                  onChange={() => setSelected(toggle(selected, v.cve_id))}
                />
              </label>
            )}
            <button type="button" onClick={() => setOpen(v.cve_id)} className="grid min-w-0 flex-1 gap-2 p-4 text-left hover:bg-accent/40">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-sm font-semibold">{v.cve_id}</span>
                <TriageBadge triage={v.triage} />
                <SeverityBadge severity={v.severity} score={v.cvss_score} />
                <ExploitBadges exploited={v.exploited} isKev={v.is_kev} disclosed={v.publicly_disclosed} />
                <EpssBadge score={v.epss_score} percentile={v.epss_percentile} />
                <DueBadge due={v.due_date} />
                <DevicesBadge count={v.devices_exposed} />
                {v.has_patch ? <Badge variant="success">Patch</Badge> : <Badge variant="outline">No patch listed</Badge>}
                {v.assignment?.owner && (
                  <Badge variant="outline" title={v.assignment.ticket ? `Ticket: ${v.assignment.ticket}` : 'Owner'}>
                    <UserRound className="size-3" /> {v.assignment.owner}
                    {v.assignment.ticket && <Ticket className="size-3 opacity-60" />}
                  </Badge>
                )}
                <span className="ml-auto text-xs text-muted-foreground">{formatDateTime(v.published_at ?? v.first_seen_at)}</span>
              </div>
              <div className="text-sm">{v.title}</div>
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                {v.matches.slice(0, 5).map((m) => (
                  <span key={m.product_id} className="inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5">
                    {m.product_name}
                    {m.matched_versions.length > 0 && <span className="text-muted-foreground">{m.matched_versions.join(', ')}</span>}
                    <ConfidenceBadge value={m.confidence} />
                  </span>
                ))}
                {v.patches
                  .filter((p) => p.kb)
                  .slice(0, 3)
                  .map((p) => (
                    <Badge key={p.kb} variant="outline">
                      {p.kb}
                    </Badge>
                  ))}
              </div>
            </button>
          </Card>
        ))}
      </div>

      {data && totalPages > 1 && (
        <nav className="flex items-center justify-center gap-2" aria-label="Pagination">
          <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setParams((p) => (p.set('page', String(page - 1)), p))}>
            Previous
          </Button>
          <span className="text-sm text-muted-foreground">
            Page {page} of {totalPages}
          </span>
          <Button variant="outline" size="sm" disabled={page >= totalPages} onClick={() => setParams((p) => (p.set('page', String(page + 1)), p))}>
            Next
          </Button>
        </nav>
      )}
      {open && <VulnDetailDialog cve={open} onClose={() => setOpen(null)} />}
    </>
  )
}
