import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertOctagon, AlertTriangle, CheckCircle2, CircleHelp, ExternalLink, RefreshCw, Wrench } from 'lucide-react'
import { useState } from 'react'
import { EmptyState, PageHeader } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  ApiError,
  api,
  type ServiceComponentStatus,
  type ServiceDay,
  type ServiceIncident,
  type ServiceProviderStatus,
  type ServiceState,
  type ServiceStatusOverview,
} from '@/lib/api'
import { cn, formatDateTime, relativeTime, safeHref } from '@/lib/utils'

type StateStyle = { label: string; icon: typeof CheckCircle2; badge: 'success' | 'warning' | 'destructive' | 'default' | 'outline'; bar: string; text: string }

// Status colours always come with an icon and a label (never colour alone).
export const STATE: Record<ServiceState, StateStyle> = {
  operational: { label: 'Operational', icon: CheckCircle2, badge: 'success', bar: 'bg-success', text: 'text-success' },
  maintenance: { label: 'Maintenance', icon: Wrench, badge: 'default', bar: 'bg-sky-500', text: 'text-sky-600 dark:text-sky-400' },
  degraded: { label: 'Degraded', icon: AlertTriangle, badge: 'warning', bar: 'bg-warning', text: 'text-warning' },
  partial_outage: { label: 'Partial outage', icon: AlertTriangle, badge: 'destructive', bar: 'bg-orange-600', text: 'text-orange-600 dark:text-orange-400' },
  major_outage: { label: 'Major outage', icon: AlertOctagon, badge: 'destructive', bar: 'bg-destructive', text: 'text-destructive' },
  unknown: { label: 'Not checked', icon: CircleHelp, badge: 'outline', bar: 'bg-muted-foreground/30', text: 'text-muted-foreground' },
}

export function ServiceStateBadge({ state }: { state: ServiceState }) {
  const s = STATE[state] ?? STATE.unknown
  return (
    <Badge variant={s.badge}>
      <s.icon className="size-3" aria-hidden />
      {s.label}
    </Badge>
  )
}

/** "99.95 %" — two decimals, as small differences matter near 100 %. */
export function formatUptime(v: number | null | undefined): string {
  if (v === null || v === undefined) return '—'
  if (v >= 100) return '100 %'
  return `${(Math.floor(v * 100) / 100).toFixed(2)} %`
}

function minutes(n: number): string {
  return n >= 90 ? `${Math.round(n / 6) / 10} h` : `${n} min`
}

export function dayTitle(d: ServiceDay): string {
  if (d.worst === null) return `${d.date}: not measured`
  const parts = [`${d.date}: ${formatUptime(d.uptime)} up`]
  if (d.down_minutes) parts.push(`outage ${minutes(d.down_minutes)}`)
  if (d.degraded_minutes) parts.push(`degraded ${minutes(d.degraded_minutes)}`)
  if (d.maintenance_minutes) parts.push(`maintenance ${minutes(d.maintenance_minutes)}`)
  if (d.unknown_minutes) parts.push(`not checked ${minutes(d.unknown_minutes)}`)
  return parts.join(' · ')
}

const RANGES = [30, 90] as const
type Range = (typeof RANGES)[number]

function DayBars({ days, name }: { days: ServiceDay[]; name: string }) {
  return (
    <div className="flex h-7 items-stretch gap-px" role="img" aria-label={`${name}: daily status, oldest first`}>
      {days.map((d) => (
        <span
          key={d.date}
          title={dayTitle(d)}
          className={cn('min-w-0.5 flex-1 rounded-[2px] transition-opacity hover:opacity-70', d.worst ? STATE[d.worst].bar : 'bg-muted')}
        />
      ))}
    </div>
  )
}

const WINDOWS = ['24h', '7d', '30d', '90d'] as const

function ComponentRow({ c, range }: { c: ServiceComponentStatus; range: Range }) {
  return (
    <li className="grid gap-2 py-2.5 md:grid-cols-[minmax(12rem,1.3fr)_minmax(16rem,1fr)_minmax(10rem,1.6fr)] md:items-center md:gap-4">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-medium">{c.name}</span>
          <ServiceStateBadge state={c.status} />
        </div>
        <div className="mt-0.5 text-xs text-muted-foreground">
          {c.note && <span className="mr-1">{c.note} ·</span>}
          <span title={formatDateTime(c.status_since)}>since {relativeTime(c.status_since)}</span>
        </div>
      </div>
      <dl className="grid grid-cols-4 gap-2 text-xs">
        {WINDOWS.map((w) => (
          <div key={w}>
            <dt className="text-muted-foreground">{w}</dt>
            <dd className="font-medium tabular-nums" title={c.uptime[w] === null ? 'Not measured yet' : undefined}>
              {formatUptime(c.uptime[w])}
            </dd>
          </div>
        ))}
      </dl>
      <DayBars days={c.days.slice(-range)} name={c.name} />
    </li>
  )
}

function IncidentItem({ i }: { i: ServiceIncident }) {
  const href = safeHref(i.url)
  const when = i.updated_at ?? i.started_at
  return (
    <li className="grid gap-0.5 rounded-md border px-3 py-2">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        {href ? (
          <a href={href} target="_blank" rel="noreferrer noopener" className="font-medium hover:underline">
            {i.title}
          </a>
        ) : (
          <span className="font-medium">{i.title}</span>
        )}
        {i.status && <Badge variant={i.ongoing ? 'warning' : 'outline'}>{i.status}</Badge>}
      </div>
      {i.detail && <p className="text-xs text-muted-foreground">{i.detail}</p>}
      {when && (
        <p className="text-xs text-muted-foreground" title={formatDateTime(when)}>
          {i.updated_at ? 'updated' : 'started'} {relativeTime(when)}
        </p>
      )}
    </li>
  )
}

function groupComponents(components: ServiceComponentStatus[]) {
  const groups: { name: string | null; items: ServiceComponentStatus[] }[] = []
  for (const c of components) {
    const last = groups[groups.length - 1]
    if (last && last.name === c.group) last.items.push(c)
    else groups.push({ name: c.group, items: [c] })
  }
  return groups
}

function ProviderCard({ p, range }: { p: ServiceProviderStatus; range: Range }) {
  const ongoing = p.incidents.filter((i) => i.ongoing)
  const recent = p.incidents.filter((i) => !i.ongoing)
  const since = p.components.map((c) => c.measured_since).sort()[0]
  return (
    <Card id={`provider-${p.key}`} className="scroll-mt-4">
      <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-base font-semibold">{p.name}</h2>
          <ServiceStateBadge state={p.status} />
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
          {p.last_checked_at && <span title={formatDateTime(p.last_checked_at)}>checked {relativeTime(p.last_checked_at)}</span>}
          {since && <span title={formatDateTime(since)}>measured since {formatDateTime(since)}</span>}
          <a href={safeHref(p.page_url)} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-primary hover:underline">
            Status page <ExternalLink className="size-3" aria-hidden />
          </a>
        </div>
      </CardHeader>
      <CardContent className="grid gap-4">
        {p.error && (
          <Alert>
            The status page could not be read at the last check ({p.error}).
            {p.last_success_at ? ` Last successful check ${relativeTime(p.last_success_at)}.` : ''}
          </Alert>
        )}
        {ongoing.length > 0 && (
          <section className="grid gap-2">
            <h3 className="text-sm font-medium">Current incidents and maintenance</h3>
            <ul className="grid gap-2">
              {ongoing.map((i, n) => (
                <IncidentItem key={`${i.title}-${n}`} i={i} />
              ))}
            </ul>
          </section>
        )}
        {p.components.length === 0 && !p.error && <p className="text-sm text-muted-foreground">Not checked yet.</p>}
        {groupComponents(p.components).map((g, n) => (
          <section key={`${g.name}-${n}`}>
            {g.name && <h3 className="text-xs font-medium tracking-wide text-muted-foreground uppercase">{g.name}</h3>}
            <ul className="divide-y">
              {g.items.map((c) => (
                <ComponentRow key={c.id} c={c} range={range} />
              ))}
            </ul>
          </section>
        ))}
        {recent.length > 0 && (
          <details className="group">
            <summary className="cursor-pointer text-sm text-muted-foreground hover:text-foreground">Recent updates ({recent.length})</summary>
            <ul className="mt-2 grid gap-2">
              {recent.map((i, n) => (
                <IncidentItem key={`${i.title}-${n}`} i={i} />
              ))}
            </ul>
          </details>
        )}
      </CardContent>
    </Card>
  )
}

function Legend() {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground" aria-label="Colour legend">
      {(Object.keys(STATE) as ServiceState[]).map((s) => (
        <li key={s} className="inline-flex items-center gap-1.5">
          <span className={cn('inline-block size-3 rounded-[2px]', STATE[s].bar)} aria-hidden />
          {STATE[s].label}
        </li>
      ))}
      <li className="inline-flex items-center gap-1.5">
        <span className="inline-block size-3 rounded-[2px] bg-muted" aria-hidden />
        No data yet
      </li>
    </ul>
  )
}

export function ServiceStatusPage() {
  const qc = useQueryClient()
  const [range, setRange] = useState<Range>(90)
  const [message, setMessage] = useState<string | null>(null)
  const q = useQuery({
    queryKey: ['service-status'],
    queryFn: () => api<ServiceStatusOverview>('/api/service-status'),
    refetchInterval: 60_000,
  })
  const check = useMutation({
    mutationFn: () => api<{ checked: boolean }>('/api/service-status/check', { method: 'POST' }),
    onSuccess: () => {
      setMessage(null)
      void qc.invalidateQueries({ queryKey: ['service-status'] })
      void qc.invalidateQueries({ queryKey: ['dashboard'] })
    },
    onError: (e) => setMessage(e instanceof ApiError ? e.message : 'The check failed.'),
  })
  const data = q.data
  return (
    <div className="grid gap-6">
      <PageHeader
        title="Service Status"
        description={
          <>
            Microsoft, NinjaOne, Huntress, Printix and Bitwarden, read from their public status pages
            {data ? ` every ${data.interval_minutes} minutes` : ''}. The providers publish only the current state — uptime is measured by
            the portal from its own checks: the share of checked time without a partial or major outage. Time the portal could not check is
            left out.
          </>
        }
        actions={
          <Button size="sm" variant="outline" onClick={() => check.mutate()} disabled={check.isPending || data?.enabled === false}>
            <RefreshCw className={cn(check.isPending && 'animate-spin')} /> {check.isPending ? 'Checking…' : 'Check now'}
          </Button>
        }
      />
      {message && <Alert>{message}</Alert>}
      {q.isError && <Alert>Could not load the service status: {(q.error as Error).message}</Alert>}
      {data && !data.enabled && (
        <Alert variant="info">The regular check is switched off (SERVICE_STATUS_ENABLED=false). The page shows the last recorded state.</Alert>
      )}
      {data && (
        <>
          <ul className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            {data.providers.map((p) => {
              const s = STATE[p.status] ?? STATE.unknown
              return (
                <li key={p.key}>
                  <a href={`#provider-${p.key}`} className="block rounded-lg border bg-card p-4 shadow-xs transition-colors hover:bg-accent">
                    <div className="text-sm text-muted-foreground">{p.name}</div>
                    <div className="mt-1.5 flex items-center gap-1.5 text-sm font-semibold">
                      <s.icon className={cn('size-4', s.text)} aria-hidden />
                      {s.label}
                    </div>
                  </a>
                </li>
              )
            })}
          </ul>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <Legend />
            <div className="inline-flex rounded-md border p-0.5 text-xs" role="group" aria-label="Days shown in the bars">
              {RANGES.map((r) => (
                <button
                  key={r}
                  type="button"
                  aria-pressed={range === r}
                  onClick={() => setRange(r)}
                  className={cn('rounded px-2.5 py-1', range === r ? 'bg-primary/12 font-medium text-primary' : 'text-muted-foreground hover:bg-accent')}
                >
                  {r} days
                </button>
              ))}
            </div>
          </div>
          {data.providers.every((p) => p.components.length === 0 && !p.error) ? (
            <EmptyState title="No checks yet">The worker checks the status pages a minute after it starts. Or use “Check now”.</EmptyState>
          ) : (
            data.providers.map((p) => <ProviderCard key={p.key} p={p} range={range} />)
          )}
        </>
      )}
    </div>
  )
}
