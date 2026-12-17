import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, GitCommitHorizontal, Loader2, RefreshCw, RotateCw } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ApiError, api, type UpdaterCommit, type UpdaterStatus } from '@/lib/api'
import { formatDateTime, relativeTime } from '@/lib/utils'

const PAGE_LOADED_AT = Date.now()

function Commit({ c }: { c: UpdaterCommit }) {
  return (
    <li className="flex items-baseline gap-2 text-sm">
      <code className="shrink-0 font-mono text-xs text-muted-foreground">{c.sha.slice(0, 7)}</code>
      <span className="min-w-0 flex-1 truncate" title={c.subject}>
        {c.subject}
      </span>
      {c.date && (
        <span className="shrink-0 text-xs text-muted-foreground" title={formatDateTime(c.date)}>
          {relativeTime(c.date)}
        </span>
      )}
    </li>
  )
}

const SETUP = (
  <>
    On the VM, once: <code className="rounded bg-muted px-1 font-mono text-xs">sudo ./scripts/install-updater.sh</code> (see docs/deployment-standalone.md, “Updates from the web
    interface”).
  </>
)

/** Standalone VM: show new commits on GitHub and deploy them — the host-side updater does the work. */
export function UpdatesCard() {
  const qc = useQueryClient()
  const [message, setMessage] = useState<string | null>(null)
  // The web container restarts at the end of an update: requests fail for a minute — keep polling then.
  const busyRef = useRef(false)
  const q = useQuery({
    queryKey: ['system-updater'],
    queryFn: () => api<UpdaterStatus>('/api/system/updater'),
    refetchInterval: (query) => {
      const d = query.state.data
      const busy = d?.configured && (d.state !== 'idle' || d.requested.length > 0)
      return busy || (busyRef.current && query.state.status === 'error') ? 3000 : 60_000
    },
    retry: (n) => busyRef.current || n < 2,
  })
  const d = q.data
  const busy = !!d?.configured && (d.state !== 'idle' || d.requested.length > 0)
  useEffect(() => {
    if (busy) busyRef.current = true
    else if (d) busyRef.current = false
  }, [busy, d])

  const act = useMutation({
    mutationFn: (action: 'update' | 'check') => api<UpdaterStatus>(`/api/system/updater/${action}`, { method: 'POST' }),
    onSuccess: (data) => {
      setMessage(null)
      busyRef.current = true
      qc.setQueryData(['system-updater'], data)
    },
    onError: (e) => setMessage(e instanceof ApiError ? e.message : 'The request failed.'),
  })

  function update(count: number) {
    const what = count > 0 ? `${count} new commit${count === 1 ? '' : 's'}` : 'the current version again'
    if (window.confirm(`Deploy ${what}? The new version is built on the VM, then the portal restarts and is unavailable for about a minute.`)) act.mutate('update')
  }

  const last = d?.configured ? d.last_update : null
  const restarted = !!last?.finished_at && last.result === 'succeeded' && Date.parse(last.finished_at) > PAGE_LOADED_AT
  const reconnecting = busyRef.current && q.isError

  return (
    <Card className="md:col-span-2" id="updates">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Download className="size-4 text-muted-foreground" /> Updates
        </CardTitle>
        <CardDescription>Deploy new commits of the main branch from here: the VM pulls them, rebuilds and restarts the portal. Data is kept.</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {q.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
        {reconnecting && (
          <Alert variant="info" className="flex items-center gap-2">
            <Loader2 className="size-4 animate-spin" aria-hidden /> The portal is restarting with the new version — reconnecting…
          </Alert>
        )}
        {q.isError && !reconnecting && <Alert>Could not load the update status: {(q.error as Error).message}</Alert>}
        {message && <Alert>{message}</Alert>}
        {d && !d.configured && (
          <p className="text-sm text-muted-foreground">
            Not set up. With Coolify, new commits are deployed by Coolify. On a standalone VM, update with <code className="font-mono text-xs">./scripts/update-standalone.sh</code> — or, to do it from
            here: {SETUP}
          </p>
        )}
        {d?.configured && !d.installed && <Alert variant="info">The folder is mounted, but the host side has not answered yet. {SETUP}</Alert>}
        {d?.configured && d.installed && (
          <>
            {restarted && (
              <Alert variant="info" className="flex flex-wrap items-center justify-between gap-2">
                <span>The new version is running. Reload the page to use it.</span>
                <Button size="sm" onClick={() => window.location.reload()}>
                  <RotateCw /> Reload
                </Button>
              </Alert>
            )}
            <div className="grid gap-1">
              <div className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Running version</div>
              {d.current ? (
                <ul>
                  <Commit c={d.current} />
                </ul>
              ) : (
                <p className="text-sm text-muted-foreground">—</p>
              )}
            </div>
            <div className="grid gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-medium tracking-wide text-muted-foreground uppercase">
                  New on {d.branch} {d.pending_count > 0 && <Badge className="ml-1">{d.pending_count}</Badge>}
                </div>
                <span className="text-xs text-muted-foreground" title={formatDateTime(d.checked_at)}>
                  {d.checked_at ? `checked ${relativeTime(d.checked_at)}` : 'not checked yet'}
                </span>
              </div>
              {d.check_error && <Alert>GitHub could not be reached at the last check: {d.check_error}</Alert>}
              {d.check_stale && !busy && (
                <Alert variant="info">The last check is more than two hours old — is the updater timer running on the VM? ({SETUP})</Alert>
              )}
              {d.pending.length > 0 ? (
                <ul className="grid gap-1">
                  {d.pending.slice(0, 15).map((c) => (
                    <Commit key={c.sha} c={c} />
                  ))}
                  {d.pending_count > 15 && <li className="text-xs text-muted-foreground">… and {d.pending_count - 15} more</li>}
                </ul>
              ) : (
                <p className="text-sm text-muted-foreground">Up to date — nothing new on GitHub.</p>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button onClick={() => update(d.pending_count)} disabled={busy || act.isPending || reconnecting} variant={d.pending_count > 0 ? 'default' : 'outline'}>
                {d.state === 'updating' || d.requested.includes('update') ? <Loader2 className="animate-spin" /> : <Download />}
                {d.state === 'updating' ? 'Updating…' : d.requested.includes('update') ? 'Starting…' : d.pending_count > 0 ? `Update now (${d.pending_count})` : 'Redeploy'}
              </Button>
              <Button variant="outline" onClick={() => act.mutate('check')} disabled={busy || act.isPending || reconnecting}>
                <RefreshCw className={d.state === 'checking' || d.requested.includes('check') ? 'animate-spin' : undefined} /> Check for updates
              </Button>
            </div>
            {last && (
              <div className="grid gap-2 border-t pt-3">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="text-muted-foreground">Last update</span>
                  {last.result === 'succeeded' && <Badge variant="success">succeeded</Badge>}
                  {last.result === 'failed' && <Badge variant="destructive">failed</Badge>}
                  {last.result === 'running' && <Badge variant="warning">running</Badge>}
                  <span className="text-xs text-muted-foreground" title={formatDateTime(last.started_at)}>
                    {relativeTime(last.started_at)}
                  </span>
                  {last.from && last.to && last.from !== last.to && (
                    <span className="inline-flex items-center gap-1 font-mono text-xs text-muted-foreground">
                      <GitCommitHorizontal className="size-3" aria-hidden />
                      {last.from.slice(0, 7)} → {last.to.slice(0, 7)}
                    </span>
                  )}
                </div>
                {last.message && <p className="text-sm">{last.message}</p>}
                {d.log && (
                  <details open={d.state === 'updating' || last.result === 'failed'}>
                    <summary className="cursor-pointer text-sm text-muted-foreground hover:text-foreground">Log</summary>
                    <pre className="mt-2 max-h-72 overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap">{d.log}</pre>
                  </details>
                )}
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
