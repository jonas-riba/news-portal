import { useQuery } from '@tanstack/react-query'
import { Clock, Cpu, Database, RefreshCw, UserRound } from 'lucide-react'
import { type FormEvent, type ReactNode, useState } from 'react'
import { NotificationsCard } from '@/components/NotificationsCard'
import { SlaCard } from '@/components/SlaCard'
import { TenantCard } from '@/components/TenantCard'
import { UpdatesCard } from '@/components/UpdatesCard'
import { AiCard } from '@/components/AiCard'
import { BackupCard, RetentionCard } from '@/components/MaintenanceCards'
import { PageHeader } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/form'
import { api, type Dashboard, type SystemStatus } from '@/lib/api'
import { setMyName, useMyName } from '@/lib/me'
import { formatDateTime, relativeTime } from '@/lib/utils'

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 border-b py-2 text-sm last:border-0">
      <span className="text-muted-foreground">{label}</span>
      <span className="text-right">{children}</span>
    </div>
  )
}

/** The owner name this browser uses: "Me" in the owner field, "My items", "assigned to you". */
function YourNameCard() {
  const name = useMyName()
  const [draft, setDraft] = useState(name)
  const [saved, setSaved] = useState(false)
  function onSubmit(e: FormEvent) {
    e.preventDefault()
    setMyName(draft)
    setSaved(true)
  }
  return (
    <Card id="your-name">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <UserRound className="size-4 text-muted-foreground" /> Your name
        </CardTitle>
        <CardDescription>
          The portal has no sign-in (access is secured by the proxy in front of it). This browser uses the name for “Me” when you
          assign a CVE, for “My items” and for “assigned to you” on the dashboard.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={onSubmit} className="flex items-end gap-2">
          <div className="grid flex-1 gap-1.5">
            <Label htmlFor="my-name">Name</Label>
            <Input
              id="my-name"
              value={draft}
              maxLength={100}
              placeholder="e.g. Anna Muster"
              onChange={(e) => {
                setDraft(e.target.value)
                setSaved(false)
              }}
            />
          </div>
          <Button type="submit" variant="outline" aria-label="Save name">
            Save
          </Button>
        </form>
        {saved && (
          <p className="mt-2 text-xs text-muted-foreground" role="status">
            {name ? `Saved — this browser is “${name}”.` : 'Removed.'}
          </p>
        )}
      </CardContent>
    </Card>
  )
}

export function SettingsPage() {
  const status = useQuery({ queryKey: ['system-status'], queryFn: () => api<SystemStatus>('/api/system/status'), refetchInterval: 30_000 })
  const dash = useQuery({ queryKey: ['dashboard'], queryFn: () => api<Dashboard>('/api/dashboard') })
  const s = status.data

  return (
    <>
      <PageHeader
        title="Settings"
        description="Your name, schedule, notifications, system health and updates."
        actions={
          <Button variant="outline" size="sm" onClick={() => void status.refetch()} disabled={status.isFetching}>
            <RefreshCw className={status.isFetching ? 'animate-spin' : undefined} /> Refresh
          </Button>
        }
      />
      {status.isError && <Alert>Could not load the system status: {(status.error as Error).message}</Alert>}

      <div className="grid gap-4 md:grid-cols-2">
        <YourNameCard />

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Clock className="size-4 text-muted-foreground" /> Collection schedule
            </CardTitle>
            <CardDescription>Configured with environment variables (COLLECTION_TIMES, SCHEDULER_TIMEZONE).</CardDescription>
          </CardHeader>
          <CardContent>
            <Row label="Schedule">{dash.data?.collection.schedule ?? '—'}</Row>
            <Row label="Next scheduled run">{formatDateTime(dash.data?.collection.next_scheduled_at)}</Row>
          </CardContent>
        </Card>

        <NotificationsCard />
        <SlaCard />
        <RetentionCard />
        <TenantCard />
        <AiCard />

        <BackupCard backup={s?.backup} dbSize={s?.database_size} />

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Database className="size-4 text-muted-foreground" /> Database
            </CardTitle>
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
              <Cpu className="size-4 text-muted-foreground" /> Worker & application
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Row label="Worker">{s ? s.worker.online ? <Badge variant="success">Online</Badge> : <Badge variant="destructive">Offline</Badge> : '—'}</Row>
            <Row label="Last heartbeat">{relativeTime(s?.worker.last_seen_at)}</Row>
            <Row label="Scheduler leader">
              <span className="font-mono text-xs">{s?.worker.leader?.hostname ?? '—'}</span>
            </Row>
            <Row label="Version">{s?.version ?? '—'}</Row>
            <Row label="Environment">{s?.environment ?? '—'}</Row>
          </CardContent>
        </Card>

        <UpdatesCard />
      </div>
      {s && !s.worker.online && (
        <Alert variant="info">
          No worker heartbeat recently. Scheduled and manual collections only run while the <code>worker</code> container is up.
        </Alert>
      )}
    </>
  )
}
