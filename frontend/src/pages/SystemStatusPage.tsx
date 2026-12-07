import { useQuery } from '@tanstack/react-query'
import { Clock, Cpu, Database, RefreshCw } from 'lucide-react'
import type { ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { api, type SystemStatus } from '@/lib/api'
import { formatDateTime, relativeTime } from '@/lib/utils'

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 border-b py-2 text-sm last:border-0">
      <span className="text-muted-foreground">{label}</span>
      <span className="text-right">{children}</span>
    </div>
  )
}

export function SystemStatusPage() {
  const q = useQuery({
    queryKey: ['system-status'],
    queryFn: () => api<SystemStatus>('/api/system/status'),
    refetchInterval: 30_000,
  })
  const s = q.data

  return (
    <div className="mx-auto grid max-w-6xl gap-6 px-4 py-8">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">System status</h1>
          <p className="text-sm text-muted-foreground">Health of the application, database and background worker.</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void q.refetch()} disabled={q.isFetching}>
          <RefreshCw className={q.isFetching ? 'animate-spin' : undefined} /> Refresh
        </Button>
      </div>

      {q.isError && <Alert>Could not load the system status: {(q.error as Error).message}</Alert>}

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Database className="size-4 text-muted-foreground" /> Database
            </CardTitle>
            <CardDescription>PostgreSQL connection and schema</CardDescription>
          </CardHeader>
          <CardContent>
            <Row label="Connection">{s ? <Badge variant="success">OK</Badge> : '—'}</Row>
            <Row label="Schema revision">
              <code className="font-mono text-xs">{s?.database.schema_revision ?? '—'}</code>
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cpu className="size-4 text-muted-foreground" /> Worker
            </CardTitle>
            <CardDescription>Scheduler process (runs collections)</CardDescription>
          </CardHeader>
          <CardContent>
            <Row label="Status">
              {s ? (
                s.worker.online ? <Badge variant="success">Online</Badge> : <Badge variant="destructive">Offline</Badge>
              ) : (
                '—'
              )}
            </Row>
            <Row label="Last heartbeat">{relativeTime(s?.worker.last_seen_at)}</Row>
            <Row label="Scheduler leader">
              <span className="font-mono text-xs">{s?.worker.leader?.hostname ?? '—'}</span>
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Clock className="size-4 text-muted-foreground" /> Application
            </CardTitle>
            <CardDescription>Build and environment</CardDescription>
          </CardHeader>
          <CardContent>
            <Row label="Version">{s?.version ?? '—'}</Row>
            <Row label="Environment">{s?.environment ?? '—'}</Row>
            <Row label="Scheduler time zone">{s?.timezone ?? '—'}</Row>
            <Row label="Server time">{formatDateTime(s?.server_time, s?.timezone)}</Row>
          </CardContent>
        </Card>
      </div>

      {s && !s.worker.online && (
        <Alert variant="info">
          No worker heartbeat in the last {90} seconds. Scheduled collections only run while the <code>worker</code>{' '}
          container is up — check it in Coolify.
        </Alert>
      )}

      <p className="text-sm text-muted-foreground">
        The dashboard, Microsoft News, Security and the other sections are being built milestone by milestone; see{' '}
        <code>docs/implementation-plan.md</code>.
      </p>
    </div>
  )
}
