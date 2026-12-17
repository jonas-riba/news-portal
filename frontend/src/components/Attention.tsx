import { useQuery } from '@tanstack/react-query'
import { AlertOctagon, AlertTriangle, CheckCircle2, ChevronRight, Info } from 'lucide-react'
import { Link } from 'react-router'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { api, type Attention, type AttentionItem } from '@/lib/api'
import { useMyName } from '@/lib/me'
import { cn } from '@/lib/utils'

/** Shared by the dashboard card and the navigation badges; refreshed every 5 minutes and after changes
 *  (the key starts with "dashboard", which mutations already invalidate). */
export function useAttention() {
  const me = useMyName() // for "assigned to you"
  return useQuery({
    queryKey: ['dashboard', 'attention', me],
    queryFn: () => api<Attention>(`/api/dashboard/attention${me ? `?me=${encodeURIComponent(me)}` : ''}`),
    refetchInterval: 5 * 60_000,
    staleTime: 30_000,
  })
}

const LEVEL: Record<AttentionItem['level'], { icon: typeof Info; tone: string; label: string }> = {
  critical: { icon: AlertOctagon, tone: 'text-destructive', label: 'Urgent' },
  warning: { icon: AlertTriangle, tone: 'text-amber-600 dark:text-amber-400', label: 'Soon' },
  info: { icon: Info, tone: 'text-primary', label: 'To read' },
}

export function AttentionCard() {
  const q = useAttention()
  const items = q.data?.items ?? []
  return (
    <Card>
      <CardHeader>
        <CardTitle>Needs your attention</CardTitle>
        <CardDescription>What to do today, most urgent first — each line opens the filtered list.</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-1.5">
        {q.isLoading && <p className="text-sm text-muted-foreground">Checking…</p>}
        {q.isError && <p className="text-sm text-destructive">Could not load the list: {(q.error as Error).message}</p>}
        {q.data && items.length === 0 && (
          <p className="flex items-center gap-2 text-sm">
            <CheckCircle2 className="size-5 text-emerald-600 dark:text-emerald-400" aria-hidden />
            All clear — nothing needs action right now.
          </p>
        )}
        <ul className="grid gap-1.5">
          {items.map((i) => {
            const l = LEVEL[i.level]
            return (
              <li key={i.key}>
                <Link
                  to={i.href}
                  className="group flex items-start gap-3 rounded-md border px-3 py-2.5 transition-colors hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:outline-none"
                >
                  <l.icon className={cn('mt-0.5 size-5 shrink-0', l.tone)} aria-hidden />
                  <span className="grid min-w-0 flex-1 gap-0.5">
                    <span className="text-sm font-medium">
                      <span className="sr-only">{l.label}: </span>
                      {i.title}
                    </span>
                    <span className="text-xs text-muted-foreground">{i.detail}</span>
                  </span>
                  <ChevronRight className="mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform group-hover:translate-x-0.5" aria-hidden />
                </Link>
              </li>
            )
          })}
        </ul>
      </CardContent>
    </Card>
  )
}
