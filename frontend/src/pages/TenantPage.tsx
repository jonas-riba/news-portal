import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Activity, Building2, CalendarClock, Megaphone, RefreshCw, Search, X } from 'lucide-react'
import { type FormEvent, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { EmptyState, PageHeader, RunNowButton, Select, StatCard } from '@/components/common'
import { SavedViews } from '@/components/SavedViews'
import { TimeRangeFilter } from '@/components/TimeRangeFilter'
import { withRange } from '@/lib/timeRange'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card } from '@/components/ui/card'
import { Input } from '@/components/ui/form'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/overlay'
import { api, type TenantFacets, type TenantItem, type TenantKind, type TenantPage as TenantPageData, type TenantStatus } from '@/lib/api'
import { cn, formatDateTime, relativeTime } from '@/lib/utils'

const PAGE_SIZE = 25

/** Graph's camelCase enum values ("serviceDegradation", "planForChange") as readable words. */
export function humanize(value: string | null | undefined): string {
  if (!value) return ''
  const words = value.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase()
  return words.charAt(0).toUpperCase() + words.slice(1)
}

function ItemBadges({ i }: { i: TenantItem }) {
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {i.kind === 'issue' ? (
        <>
          <Badge variant={i.is_resolved ? 'success' : i.category === 'incident' ? 'destructive' : 'warning'}>
            {i.is_resolved ? 'Resolved' : humanize(i.category) || 'Issue'}
          </Badge>
          {i.status && !i.is_resolved && <Badge variant="outline">{humanize(i.status)}</Badge>}
        </>
      ) : (
        <>
          {i.category && <Badge variant="outline">{humanize(i.category)}</Badge>}
          {i.is_major_change && <Badge variant="warning">Major change</Badge>}
          {i.severity && i.severity !== 'normal' && <Badge variant="destructive">{humanize(i.severity)}</Badge>}
          {i.action_required_by && <Badge variant="default">Act by {formatDateTime(i.action_required_by).split(',')[0]}</Badge>}
        </>
      )}
      <span className="font-mono text-xs text-muted-foreground">{i.external_id}</span>
    </div>
  )
}

function ItemDialog({ id, onClose }: { id: number; onClose: () => void }) {
  const q = useQuery({ queryKey: ['tenant-item', id], queryFn: () => api<TenantItem>(`/api/tenant/items/${id}`) })
  const i = q.data
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[90dvh] max-w-3xl overflow-y-auto">
        <div className="grid gap-1 pr-6">
          <DialogTitle>{i?.title ?? 'Loading…'}</DialogTitle>
          <DialogDescription>{i ? i.services.join(', ') || 'Microsoft 365' : ''}</DialogDescription>
        </div>
        {q.isError && <Alert>{(q.error as Error).message}</Alert>}
        {i && (
          <div className="grid gap-4 text-sm">
            <ItemBadges i={i} />
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
              {i.feature && (
                <>
                  <dt className="text-muted-foreground">Feature</dt>
                  <dd>{i.feature}</dd>
                </>
              )}
              {i.start_at && (
                <>
                  <dt className="text-muted-foreground">{i.kind === 'issue' ? 'Started' : 'Published'}</dt>
                  <dd>{formatDateTime(i.start_at)}</dd>
                </>
              )}
              {i.end_at && (
                <>
                  <dt className="text-muted-foreground">{i.kind === 'issue' ? 'Ended' : 'Expires'}</dt>
                  <dd>{formatDateTime(i.end_at)}</dd>
                </>
              )}
              {i.action_required_by && (
                <>
                  <dt className="text-muted-foreground">Action required by</dt>
                  <dd className="font-medium">{formatDateTime(i.action_required_by)}</dd>
                </>
              )}
              <dt className="text-muted-foreground">Last updated</dt>
              <dd>{formatDateTime(i.last_modified_at)}</dd>
              {i.tags.length > 0 && (
                <>
                  <dt className="text-muted-foreground">Tags</dt>
                  <dd>{i.tags.join(', ')}</dd>
                </>
              )}
            </dl>
            <div className="whitespace-pre-line leading-relaxed">{i.body_text || i.summary || 'No text provided by Microsoft.'}</div>
            <p className="text-xs text-muted-foreground">
              Source: Microsoft Graph service communications of your tenant. Open the Microsoft 365 admin center for the full history and to mark
              messages as read there.
            </p>
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

export function TenantPage() {
  const [params, setParams] = useSearchParams()
  const [search, setSearch] = useState(params.get('q') ?? '')
  const item = Number(params.get('item'))
  const open = Number.isInteger(item) && item > 0 ? item : null
  const setOpen = (id: number | null) => {
    const next = new URLSearchParams(params)
    if (id) next.set('item', String(id))
    else next.delete('item')
    setParams(next, { replace: true })
  }
  useEffect(() => setSearch(params.get('q') ?? ''), [params])
  const kind = (params.get('kind') === 'message' ? 'message' : 'issue') as TenantKind
  const set = (key: string, value: string | null) => {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    next.delete('page')
    setParams(next, { replace: true })
  }
  const switchKind = (k: TenantKind) => setParams(k === 'issue' ? {} : { kind: k }, { replace: true })
  const page = Number(params.get('page') ?? '1')
  const query = withRange(params)
  query.delete('item')
  query.set('kind', kind)
  query.set('page_size', String(PAGE_SIZE))

  const status = useQuery({ queryKey: ['tenant-status'], queryFn: () => api<TenantStatus>('/api/tenant/status') })
  const list = useQuery({
    queryKey: ['tenant-items', query.toString()],
    queryFn: () => api<TenantPageData>(`/api/tenant/items?${query.toString()}`),
    placeholderData: keepPreviousData,
    enabled: !!status.data?.configured,
  })
  const facets = useQuery({
    queryKey: ['tenant-facets', kind],
    queryFn: () => api<TenantFacets>(`/api/tenant/facets?kind=${kind}`),
    enabled: !!status.data?.configured,
    staleTime: 60_000,
  })
  const data = list.data
  const s = status.data?.summary
  const totalPages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1
  const anyFilter = [...params.keys()].some((k) => k !== 'page' && k !== 'kind' && k !== 'item')

  function onSearch(e: FormEvent) {
    e.preventDefault()
    set('q', search.trim() || null)
  }

  const toggle = (key: string, label: string) => (
    <Button variant={params.get(key) === 'true' ? 'default' : 'outline'} size="sm" onClick={() => set(key, params.get(key) === 'true' ? null : 'true')}>
      {label}
    </Button>
  )

  return (
    <>
      <PageHeader
        title="Microsoft 365 tenant"
        description="Service health and Message center of your own tenant, read through Microsoft Graph with every collection run."
        actions={
          status.data?.configured ? (
            <>
              <SavedViews page="tenant" />
              <RunNowButton />
            </>
          ) : undefined
        }
      />
      {status.isError && <Alert>Could not load the tenant status: {(status.error as Error).message}</Alert>}
      {status.data && !status.data.configured && (
        <EmptyState title="Tenant connection not configured" icon={<Building2 className="size-6" />}>
          Set MS_TENANT_ID, MS_CLIENT_ID and MS_CLIENT_SECRET in the server's .env (an Entra app registration with read-only Graph permissions) and
          restart the stack. The step-by-step guide is docs/microsoft-tenant.md in the repository; the status shows under{' '}
          <Link className="text-primary hover:underline" to="/settings">
            Settings
          </Link>
          .
        </EmptyState>
      )}

      {status.data?.configured && (
        <>
          {s && (
            <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4" aria-label="Tenant summary">
              <StatCard
                label="Active incidents"
                value={s.active_incidents}
                tone={s.active_incidents > 0 ? 'destructive' : 'default'}
                icon={<Activity className="size-4" />}
                hint={`${s.active_advisories} active advisor${s.active_advisories === 1 ? 'y' : 'ies'}`}
              />
              <StatCard label="Action required (next 30 days)" value={s.action_required_30d} icon={<CalendarClock className="size-4" />} />
              <StatCard label="Major changes (last 30 days)" value={s.major_changes_30d} icon={<Megaphone className="size-4" />} />
              <StatCard
                label="CVEs on your devices (Defender)"
                value={status.data.switches.defender ? s.exposed_cves : 'off'}
                tone={status.data.switches.defender ? 'default' : 'muted'}
                hint={
                  status.data.switches.defender ? (
                    <Link className="text-primary hover:underline" to="/security?exposed=true">
                      Open the list
                    </Link>
                  ) : (
                    'Switch on under Settings'
                  )
                }
              />
            </section>
          )}

          <div className="flex gap-1 border-b" role="tablist" aria-label="Tenant view">
            {(
              [
                ['issue', 'Service health'],
                ['message', 'Message center'],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                role="tab"
                aria-selected={kind === k}
                onClick={() => switchKind(k)}
                className={cn(
                  '-mb-px border-b-2 px-3 py-2 text-sm transition-colors',
                  kind === k ? 'border-primary font-medium text-primary' : 'border-transparent text-muted-foreground hover:text-foreground',
                )}
              >
                {label}
              </button>
            ))}
          </div>

          {kind === 'issue' && !status.data.switches.service_health && (
            <Alert variant="info">Service health collection is switched off under Settings — the list shows what was collected before.</Alert>
          )}
          {kind === 'message' && !status.data.switches.message_center && (
            <Alert variant="info">Message center collection is switched off under Settings — the list shows what was collected before.</Alert>
          )}

          <Card className="grid gap-3 p-4">
            <form onSubmit={onSearch} className="flex gap-2" role="search">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  aria-label="Search tenant messages"
                  placeholder={kind === 'issue' ? 'Title, ID (EX123456)…' : 'Title, ID (MC123456), text…'}
                  className="pl-8"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              <Button type="submit" variant="secondary">
                Search
              </Button>
            </form>
            <div className="flex flex-wrap items-center gap-2">
              <Select aria-label="Service" value={params.get('service') ?? ''} onChange={(e) => set('service', e.target.value || null)}>
                <option value="">All services</option>
                {facets.data?.services.map((c) => (
                  <option key={c.key} value={c.key}>
                    {c.key} ({c.count})
                  </option>
                ))}
              </Select>
              <Select aria-label="Category" value={params.get('category') ?? ''} onChange={(e) => set('category', e.target.value || null)}>
                <option value="">All categories</option>
                {facets.data?.categories.map((c) => (
                  <option key={c.key} value={c.key}>
                    {humanize(c.key)} ({c.count})
                  </option>
                ))}
              </Select>
              <TimeRangeFilter label="Last updated" />
              {kind === 'issue' ? (
                toggle('active', 'Active only')
              ) : (
                <>
                  {toggle('action', 'Action required')}
                  {toggle('major', 'Major changes')}
                  <Select aria-label="Sort" value={params.get('sort') ?? 'updated'} onChange={(e) => set('sort', e.target.value === 'updated' ? null : e.target.value)}>
                    <option value="updated">Latest update first</option>
                    <option value="action">Earliest action date first</option>
                  </Select>
                </>
              )}
              {anyFilter && (
                <Button variant="ghost" size="sm" onClick={() => switchKind(kind)}>
                  <X /> Clear filters
                </Button>
              )}
            </div>
          </Card>

          {list.isError && <Alert>Could not load the list: {(list.error as Error).message}</Alert>}
          <div className="flex items-center justify-between text-sm text-muted-foreground">
            <span>{data ? `${data.total} entr${data.total === 1 ? 'y' : 'ies'}` : 'Loading…'}</span>
            {list.isFetching && <RefreshCw className="size-4 animate-spin" />}
          </div>
          {data && data.items.length === 0 && (
            <EmptyState title="Nothing here">
              {anyFilter ? 'Try other filters.' : s?.has_data ? 'No entries of this kind.' : 'Collected with every scheduled run — or start one now.'}
            </EmptyState>
          )}
          <ul className="grid gap-3">
            {data?.items.map((i) => (
              <li key={i.id}>
                <Card className="grid gap-1.5 p-4">
                  <ItemBadges i={i} />
                  <button type="button" className="text-left font-medium hover:underline" onClick={() => setOpen(i.id)}>
                    {i.title}
                  </button>
                  {i.summary && <p className="line-clamp-2 text-sm text-muted-foreground">{i.summary}</p>}
                  <div className="text-xs text-muted-foreground">
                    {i.services.join(', ')}
                    {i.last_modified_at && ` · updated ${relativeTime(i.last_modified_at)}`}
                  </div>
                </Card>
              </li>
            ))}
          </ul>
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
        </>
      )}
      {open !== null && <ItemDialog id={open} onClose={() => setOpen(null)} />}
    </>
  )
}
