import { useQuery } from '@tanstack/react-query'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { EmptyState, PageHeader, RunNowButton, RunStatusBadge } from '@/components/common'
import { Alert, Badge, Card } from '@/components/ui/card'
import { api, type CollectionRun } from '@/lib/api'
import { formatDateTime } from '@/lib/utils'

function duration(r: CollectionRun): string {
  if (!r.started_at) return '—'
  const end = r.finished_at ? new Date(r.finished_at).getTime() : Date.now()
  const s = Math.max(0, Math.round((end - new Date(r.started_at).getTime()) / 1000))
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`
}

function RunDetails({ id }: { id: number }) {
  const q = useQuery({ queryKey: ['collection-run', id], queryFn: () => api<CollectionRun>(`/api/collection/runs/${id}`) })
  if (q.isPending) return <p className="text-sm text-muted-foreground">Loading steps…</p>
  if (q.isError) return <Alert>{(q.error as Error).message}</Alert>
  const steps = q.data.steps ?? []
  if (!steps.length) return <p className="text-sm text-muted-foreground">No steps recorded yet.</p>
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead className="text-left text-xs text-muted-foreground">
          <tr>
            <th className="py-1.5 pr-3 font-medium">Step</th>
            <th className="pr-3 font-medium">Status</th>
            <th className="pr-3 text-right font-medium">Seen</th>
            <th className="pr-3 text-right font-medium">New</th>
            <th className="pr-3 text-right font-medium">Updated</th>
            <th className="pr-3 text-right font-medium">Duplicates</th>
          </tr>
        </thead>
        <tbody className="divide-y">
          {steps.map((s) => (
            <tr key={s.id} className="align-top">
              <td className="py-2 pr-3">
                <div>
                  {s.step}: <span className="font-medium">{s.target}</span>
                </div>
                {s.error && <div className="mt-1 text-xs break-words text-destructive">{s.error}</div>}
              </td>
              <td className="pr-3">
                <Badge variant={s.status === 'succeeded' ? 'success' : s.status === 'failed' ? 'destructive' : 'outline'}>{s.status}</Badge>
              </td>
              <td className="pr-3 text-right tabular-nums">{s.items_seen}</td>
              <td className="pr-3 text-right tabular-nums">{s.items_new}</td>
              <td className="pr-3 text-right tabular-nums">{s.items_updated}</td>
              <td className="pr-3 text-right tabular-nums">{s.items_duplicate}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function CollectionPage() {
  const runs = useQuery({
    queryKey: ['collection-runs'],
    queryFn: () => api<CollectionRun[]>('/api/collection/runs?limit=50'),
    refetchInterval: (q) => (q.state.data?.some((r) => r.status === 'queued' || r.status === 'running') ? 3_000 : 30_000),
  })
  const [open, setOpen] = useState<number | null>(null)

  return (
    <>
      <PageHeader
        title="Collection History"
        description="Every scheduled and manual run, with per-source results and errors."
        actions={<RunNowButton />}
      />
      {runs.isError && <Alert>Could not load runs: {(runs.error as Error).message}</Alert>}
      {runs.data?.length === 0 && (
        <EmptyState title="No collection runs yet">Runs start automatically at the scheduled times — or start one now.</EmptyState>
      )}
      <div className="grid gap-2">
        {runs.data?.map((r) => {
          const n = r.stats.news
          return (
            <Card key={r.id} className="p-0">
              <button
                type="button"
                className="flex w-full flex-wrap items-center gap-x-4 gap-y-1 p-4 text-left"
                aria-expanded={open === r.id}
                onClick={() => setOpen(open === r.id ? null : r.id)}
              >
                {open === r.id ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                <span className="font-medium">#{r.id}</span>
                <RunStatusBadge status={r.status} />
                <span className="text-sm text-muted-foreground capitalize">{r.trigger}</span>
                <span className="text-sm text-muted-foreground">{formatDateTime(r.started_at ?? r.queued_at)}</span>
                <span className="text-sm text-muted-foreground">{duration(r)}</span>
                {n && (
                  <span className="ml-auto text-sm tabular-nums">
                    {n.new ?? 0} new · {n.updated ?? 0} updated · {n.duplicate ?? 0} duplicates
                    {n.failed_sources ? <span className="text-destructive"> · {n.failed_sources} failed</span> : null}
                  </span>
                )}
              </button>
              {open === r.id && (
                <div className="grid gap-3 border-t px-4 py-3">
                  {r.error_summary && <Alert className="whitespace-pre-wrap">{r.error_summary}</Alert>}
                  <RunDetails id={r.id} />
                </div>
              )}
            </Card>
          )
        })}
      </div>
    </>
  )
}
