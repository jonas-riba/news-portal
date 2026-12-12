import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { LineChart as LineIcon } from 'lucide-react'
import { useSearchParams } from 'react-router'
import { BarChart, ChartTable, Legend, LineChart, type Series, periodTitle } from '@/components/charts'
import { EmptyState, PageHeader } from '@/components/common'
import { TimeRangeFilter } from '@/components/TimeRangeFilter'
import { Alert, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { api, type Trends } from '@/lib/api'
import { withRange } from '@/lib/timeRange'
import { cn } from '@/lib/utils'

function ChartCard({ title, description, children }: { title: string; description: string; children: React.ReactNode }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">{children}</CardContent>
    </Card>
  )
}

export function TrendsPage() {
  const [params] = useSearchParams()
  const frame = withRange(params, 'from', 'to', '90d')
  const query = new URLSearchParams()
  for (const k of ['from', 'to']) if (frame.get(k)) query.set(k, frame.get(k) ?? '')
  const q = useQuery({
    queryKey: ['trends', query.toString()],
    queryFn: () => api<Trends>(`/api/trends?${query.toString()}`),
    placeholderData: keepPreviousData,
  })
  const t = q.data

  const dayLabels = t?.daily.map((d) => d.day) ?? []
  const stock: Series[] = t
    ? [
        { key: 'open', label: 'Open (affecting your products)', color: 'var(--series-1)', values: t.daily.map((d) => d.open) },
        { key: 'overdue', label: 'Overdue', color: 'var(--series-2)', values: t.daily.map((d) => d.overdue) },
        { key: 'exploited', label: 'Exploited & open', color: 'var(--series-3)', values: t.daily.map((d) => d.exploited_open) },
      ]
    : []
  const bucket = t?.bucket ?? 'week'
  const per = bucket === 'week' ? 'week' : 'month'
  const weekLabels = t?.periods.map((w) => w.period) ?? []
  const flow: Series[] = t
    ? [
        { key: 'new', label: 'Newly affecting your products', color: 'var(--series-1)', values: t.periods.map((w) => w.new_relevant) },
        { key: 'decided', label: 'Closed (patched / not affected / accepted)', color: 'var(--series-2)', values: t.periods.map((w) => w.decided) },
      ]
    : []
  const attacks: Series[] = t
    ? [
        { key: 'dach', label: 'CH / DE / AT', color: 'var(--series-1)', values: t.periods.map((w) => w.incidents_dach) },
        { key: 'other', label: 'Elsewhere / unknown', color: 'var(--series-2)', values: t.periods.map((w) => w.incidents - w.incidents_dach) },
      ]
    : []
  const partial = t?.periods.map((w) => w.partial) ?? []
  const anyPartial = partial.some(Boolean)

  return (
    <>
      <PageHeader title="Trends" description="How your exposure develops over time — open risk, what came in, what was closed." />
      <div className="flex flex-wrap items-center justify-between gap-2">
        <TimeRangeFilter fromKey="from" toKey="to" defaultPreset="90d" allowAll={false} />
        {t && (
          <span className="text-xs text-muted-foreground">
            {t.days} days · bars per {per}
          </span>
        )}
      </div>
      {q.isError && <Alert>Could not load trends: {(q.error as Error).message}</Alert>}
      {t && (
        <div className={cn('grid gap-4 transition-opacity', q.isFetching && 'opacity-60')}>
          <ChartCard
            title="Open vulnerabilities"
            description={
              t.daily.length
                ? 'Recorded once a day (the last collection run of each day counts). Open = matched to your products (confirmed or potential) and not yet patched, ruled out or accepted.'
                : 'Recorded after each collection run — the history starts with the first run after this update.'
            }
          >
            {t.daily.length === 0 ? (
              <EmptyState title="No history yet" icon={<LineIcon className="size-6" />}>
                The first data point appears after the next collection run.
              </EmptyState>
            ) : (
              <>
                <Legend series={stock} kind="line" />
                <LineChart labels={dayLabels} series={stock} ariaLabel="Open, overdue and exploited open vulnerabilities per day" />
                {t.daily.length < 3 && (
                  <p className="text-xs text-muted-foreground">
                    Only {t.daily.length} day{t.daily.length === 1 ? '' : 's'} recorded so far (since {t.first_snapshot}) — the line grows by one point per day.
                  </p>
                )}
                <ChartTable labels={dayLabels} series={stock} labelHeader="Day" />
              </>
            )}
          </ChartCard>

          <ChartCard
            title={`Vulnerabilities in and out, per ${per}`}
            description={`New: first matched one of your products that ${per}. Closed: the current decision (patched, not affected, risk accepted) was made that ${per}.`}
          >
            <Legend series={flow} kind="bar" />
            <BarChart labels={weekLabels} series={flow} ariaLabel={`New and closed vulnerabilities per ${per}`} partial={partial} bucket={bucket} />
            {anyPartial && <p className="text-xs text-muted-foreground">* {per} only partly inside the time frame (or not over yet)</p>}
            <ChartTable labels={weekLabels.map((l) => periodTitle(l, bucket))} series={flow} labelHeader={bucket === 'week' ? 'Week' : 'Month'} />
          </ChartCard>

          <ChartCard
            title={`Cyberattacks reported, per ${per}`}
            description="Breaches, ransomware leak-site claims (unverified) and newsroom reports by disclosure date."
          >
            <Legend series={attacks} kind="bar" />
            <BarChart labels={weekLabels} series={attacks} stacked ariaLabel={`Cyberattacks per ${per}, DACH and elsewhere`} partial={partial} bucket={bucket} />
            <ChartTable labels={weekLabels.map((l) => periodTitle(l, bucket))} series={attacks} labelHeader={bucket === 'week' ? 'Week' : 'Month'} />
          </ChartCard>
        </div>
      )}
    </>
  )
}
