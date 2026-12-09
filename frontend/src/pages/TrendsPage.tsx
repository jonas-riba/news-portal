import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { LineChart as LineIcon } from 'lucide-react'
import { useSearchParams } from 'react-router'
import { BarChart, ChartTable, Legend, LineChart, type Series } from '@/components/charts'
import { EmptyState, PageHeader } from '@/components/common'
import { Alert, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { api, type Trends } from '@/lib/api'
import { cn } from '@/lib/utils'

const RANGES = [30, 90, 180, 365] as const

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
  const [params, setParams] = useSearchParams()
  const days = RANGES.find((r) => String(r) === params.get('days')) ?? 90
  const q = useQuery({
    queryKey: ['trends', days],
    queryFn: () => api<Trends>(`/api/trends?days=${days}`),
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
  const weekLabels = t?.weekly.map((w) => w.week) ?? []
  const flow: Series[] = t
    ? [
        { key: 'new', label: 'Newly affecting your products', color: 'var(--series-1)', values: t.weekly.map((w) => w.new_relevant) },
        { key: 'decided', label: 'Closed (patched / not affected / accepted)', color: 'var(--series-2)', values: t.weekly.map((w) => w.decided) },
      ]
    : []
  const attacks: Series[] = t
    ? [
        { key: 'dach', label: 'CH / DE / AT', color: 'var(--series-1)', values: t.weekly.map((w) => w.incidents_dach) },
        { key: 'other', label: 'Elsewhere / unknown', color: 'var(--series-2)', values: t.weekly.map((w) => w.incidents - w.incidents_dach) },
      ]
    : []
  const partial = !!t?.weekly.at(-1)?.partial

  return (
    <>
      <PageHeader title="Trends" description="How your exposure develops over time — open risk, what came in, what was closed." />
      <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Time range">
        {RANGES.map((r) => (
          <button
            key={r}
            type="button"
            aria-pressed={r === days}
            onClick={() => setParams(r === 90 ? {} : { days: String(r) }, { replace: true })}
            className={cn(
              'rounded-md border px-3 py-1.5 text-sm transition-colors',
              r === days ? 'border-primary bg-primary/12 font-medium text-primary' : 'hover:bg-accent',
            )}
          >
            Last {r} days
          </button>
        ))}
      </div>
      {q.isError && <Alert>Could not load trends: {(q.error as Error).message}</Alert>}
      {t && (
        <div className={cn('grid gap-4 transition-opacity', q.isFetching && 'opacity-60')}>
          <ChartCard
            title="Open vulnerabilities"
            description={
              t.daily.length
                ? 'Recorded after each daily collection run. Open = matched to your products (confirmed or potential) and not yet patched, ruled out or accepted.'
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
                    Only {t.daily.length} day{t.daily.length === 1 ? '' : 's'} recorded so far (since {t.first_snapshot}) — the line grows with every daily run.
                  </p>
                )}
                <ChartTable labels={dayLabels} series={stock} labelHeader="Day" />
              </>
            )}
          </ChartCard>

          <ChartCard
            title="Vulnerabilities in and out, per week"
            description="New: first matched one of your products that week. Closed: the current decision (patched, not affected, risk accepted) was made that week."
          >
            <Legend series={flow} kind="bar" />
            <BarChart labels={weekLabels} series={flow} ariaLabel="New and closed vulnerabilities per week" partialLast={partial} />
            {partial && <p className="text-xs text-muted-foreground">* current week, not complete yet</p>}
            <ChartTable labels={weekLabels} series={flow} labelHeader="Week of" />
          </ChartCard>

          <ChartCard
            title="Cyberattacks reported, per week"
            description="Breaches, ransomware leak-site claims (unverified) and newsroom reports by disclosure date."
          >
            <Legend series={attacks} kind="bar" />
            <BarChart labels={weekLabels} series={attacks} stacked ariaLabel="Cyberattacks per week, DACH and elsewhere" partialLast={partial} />
            <ChartTable labels={weekLabels} series={attacks} labelHeader="Week of" />
          </ChartCard>
        </div>
      )}
    </>
  )
}
