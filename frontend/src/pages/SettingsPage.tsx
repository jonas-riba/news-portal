import { useQuery } from '@tanstack/react-query'
import { Clock, Cpu, Database, KeyRound, RefreshCw } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { ChangePasswordDialog } from '@/components/ChangePasswordDialog'
import { NotificationsCard } from '@/components/NotificationsCard'
import { SlaCard } from '@/components/SlaCard'
import { TenantCard } from '@/components/TenantCard'
import { AiCard } from '@/components/AiCard'
import { BackupCard, RetentionCard } from '@/components/MaintenanceCards'
import { PageHeader } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { api, type Dashboard, isAdmin, type SystemStatus } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { formatDateTime, relativeTime } from '@/lib/utils'

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 border-b py-2 text-sm last:border-0">
      <span className="text-muted-foreground">{label}</span>
      <span className="text-right">{children}</span>
    </div>
  )
}

export function SettingsPage() {
  const { user } = useAuth()
  const [pwOpen, setPwOpen] = useState(false)
  const status = useQuery({ queryKey: ['system-status'], queryFn: () => api<SystemStatus>('/api/system/status'), refetchInterval: 30_000 })
  const dash = useQuery({ queryKey: ['dashboard'], queryFn: () => api<Dashboard>('/api/dashboard') })
  const s = status.data
  const admin = isAdmin(user)

  return (
    <>
      <PageHeader
        title="Settings"
        description={
          admin ? 'Account, schedule, notifications and system health.' : 'Your account and system health. Policies are managed by an administrator.'
        }
        actions={
          <Button variant="outline" size="sm" onClick={() => void status.refetch()} disabled={status.isFetching}>
            <RefreshCw className={status.isFetching ? 'animate-spin' : undefined} /> Refresh
          </Button>
        }
      />
      {status.isError && <Alert>Could not load the system status: {(status.error as Error).message}</Alert>}

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="size-4 text-muted-foreground" /> Account
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Row label="Username">{user?.username}</Row>
            {user?.display_name && <Row label="Name">{user.display_name}</Row>}
            <Row label="Role">{admin ? 'Administrator' : 'Reader (read-only)'}</Row>
            <Row label="Sign-in">{user?.auth_provider === 'entra' ? 'Microsoft account (Entra ID)' : 'Local account'}</Row>
            {user?.auth_provider !== 'entra' && (
              <Button className="mt-3" variant="outline" size="sm" onClick={() => setPwOpen(true)}>
                Change password
              </Button>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Clock className="size-4 text-muted-foreground" /> Collection schedule
            </CardTitle>
            <CardDescription>Configured with environment variables (COLLECTION_HOUR, COLLECTION_MINUTE, SCHEDULER_TIMEZONE).</CardDescription>
          </CardHeader>
          <CardContent>
            <Row label="Schedule">{dash.data?.collection.schedule ?? '—'}</Row>
            <Row label="Next scheduled run">{formatDateTime(dash.data?.collection.next_scheduled_at)}</Row>
          </CardContent>
        </Card>

        {admin && (
          <>
            <NotificationsCard />
            <SlaCard />
            <RetentionCard />
            <TenantCard />
            <AiCard />
          </>
        )}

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
      </div>
      {s && !s.worker.online && (
        <Alert variant="info">
          No worker heartbeat recently. Scheduled and manual collections only run while the <code>worker</code> container is up.
        </Alert>
      )}
      <ChangePasswordDialog open={pwOpen} onOpenChange={setPwOpen} />
    </>
  )
}
