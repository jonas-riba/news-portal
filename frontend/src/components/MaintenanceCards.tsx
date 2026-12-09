import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Archive, HardDriveDownload } from 'lucide-react'
import { type ReactNode, useEffect, useState } from 'react'
import { Switch } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/form'
import { ApiError, api, type BackupStatus, type RetentionPolicy } from '@/lib/api'
import { formatBytes, formatDateTime } from '@/lib/utils'

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 border-b py-2 text-sm last:border-0">
      <span className="text-muted-foreground">{label}</span>
      <span className="text-right">{children}</span>
    </div>
  )
}

export function backupAge(b: BackupStatus): string {
  if (!b.recorded || b.age_hours == null) return 'none recorded'
  return b.age_hours < 1 ? 'less than an hour ago' : b.age_hours < 48 ? `${Math.round(b.age_hours)} h ago` : `${Math.round(b.age_hours / 24)} days ago`
}

export function BackupBadge({ b }: { b: BackupStatus }) {
  if (!b.recorded) return <Badge variant="outline">none recorded</Badge>
  return b.stale ? <Badge variant="destructive">{backupAge(b)} — overdue</Badge> : <Badge variant="success">{backupAge(b)}</Badge>
}

export function BackupCard({ backup, dbSize }: { backup?: BackupStatus; dbSize?: number | null }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <HardDriveDownload className="size-4 text-muted-foreground" /> Backups
        </CardTitle>
        <CardDescription>
          Recorded by <code>scripts/backup.sh</code> on the server (cron). A warning appears here, on the dashboard and in the notification digest when
          the last backup is older than {backup?.max_age_hours ?? 26} hours.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <Row label="Last backup">{backup ? <BackupBadge b={backup} /> : '—'}</Row>
        {backup?.recorded && (
          <>
            <Row label="Time">{formatDateTime(backup.at)}</Row>
            <Row label="File">
              <span className="font-mono text-xs">{backup.file}</span> ({formatBytes(backup.size)})
            </Row>
          </>
        )}
        <Row label="Database size">{formatBytes(dbSize)}</Row>
        {backup && !backup.recorded && (
          <p className="mt-2 text-xs text-muted-foreground">
            No backup recorded yet. Set up the daily cron job described in docs/backup-restore.md — the first run appears here.
          </p>
        )}
      </CardContent>
    </Card>
  )
}

export function RetentionCard() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['retention'], queryFn: () => api<RetentionPolicy>('/api/retention') })
  const [p, setP] = useState<RetentionPolicy | null>(null)
  useEffect(() => {
    if (q.data && p === null) setP(q.data)
  }, [q.data, p])
  const save = useMutation({
    mutationFn: () => api<RetentionPolicy>('/api/retention', { method: 'PUT', json: p }),
    onSuccess: (d) => {
      qc.setQueryData(['retention'], d)
      setP(d)
    },
  })
  const dirty = !!(p && q.data && JSON.stringify(p) !== JSON.stringify(q.data))
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Archive className="size-4 text-muted-foreground" /> Data retention
        </CardTitle>
        <CardDescription>
          Delete old news and cyberattack entries after each collection run, so the database stays small. Bookmarked articles and all vulnerability
          data (history, assessments) are always kept.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        {q.isError && <Alert>{(q.error as Error).message}</Alert>}
        {p && (
          <>
            <label className="flex items-center gap-2 text-sm">
              <Switch label="Delete old entries" checked={p.enabled} onChange={(v) => setP({ ...p, enabled: v })} />
              Delete old entries
            </label>
            <div className="grid grid-cols-2 gap-2">
              <div className="grid gap-1">
                <Label htmlFor="ret-articles" className="text-xs">
                  Keep news for (days)
                </Label>
                <Input id="ret-articles" type="number" min={30} max={3650} disabled={!p.enabled} value={String(p.articles_days)} onChange={(e) => setP({ ...p, articles_days: Number(e.target.value) })} />
              </div>
              <div className="grid gap-1">
                <Label htmlFor="ret-incidents" className="text-xs">
                  Keep cyberattacks for (days)
                </Label>
                <Input id="ret-incidents" type="number" min={30} max={3650} disabled={!p.enabled} value={String(p.incidents_days)} onChange={(e) => setP({ ...p, incidents_days: Number(e.target.value) })} />
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button size="sm" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>
                {save.isPending ? 'Saving…' : 'Save'}
              </Button>
              {save.isError && <span className="text-sm text-destructive">{save.error instanceof ApiError ? save.error.message : 'Could not save.'}</span>}
            </div>
            <p className="text-xs text-muted-foreground">Collection history older than 400 days is always removed.</p>
          </>
        )}
      </CardContent>
    </Card>
  )
}
