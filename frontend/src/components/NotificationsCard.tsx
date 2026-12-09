import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bell, Eye, Send } from 'lucide-react'
import { type ReactNode, useEffect, useState } from 'react'
import { Link } from 'react-router'
import { Select, Switch } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/form'
import { ApiError, api, type NotificationConfig, type NotificationPreview, type NotificationState } from '@/lib/api'
import { formatDateTime } from '@/lib/utils'

function ChannelRow({
  title,
  checked,
  onChange,
  configured,
  envHint,
  children,
}: {
  title: string
  checked: boolean
  onChange: (v: boolean) => void
  configured: boolean
  envHint: string
  children?: ReactNode
}) {
  return (
    <div className="grid gap-2 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Switch label={`Send to ${title}`} checked={checked} onChange={onChange} disabled={!configured} />
        <span className="font-medium">{title}</span>
        {configured ? <Badge variant="success">configured</Badge> : <Badge variant="outline">not configured</Badge>}
      </div>
      {!configured && (
        <p className="text-xs text-muted-foreground">
          Set <code>{envHint}</code> in the environment (<code>.env</code> on the VM or Coolify variables) and redeploy.
        </p>
      )}
      {children}
    </div>
  )
}

const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']

export function NotificationsCard() {
  const qc = useQueryClient()
  const state = useQuery({ queryKey: ['notifications'], queryFn: () => api<NotificationState>('/api/notifications') })
  const [cfg, setCfg] = useState<NotificationConfig | null>(null)
  const [recipients, setRecipients] = useState('')
  useEffect(() => {
    if (state.data && cfg === null) {
      setCfg(state.data.config)
      setRecipients(state.data.config.email_to.join(', '))
    }
  }, [state.data, cfg])

  const body = () => ({ ...cfg!, email_to: recipients.split(/[,;\s]+/).filter(Boolean) })
  const save = useMutation({
    mutationFn: () => api<NotificationState>('/api/notifications', { method: 'PUT', json: body() }),
    onSuccess: (d) => {
      qc.setQueryData(['notifications'], d)
      setCfg(d.config)
      setRecipients(d.config.email_to.join(', '))
    },
  })
  const test = useMutation({ mutationFn: () => api<{ results: Record<string, string> }>('/api/notifications/test', { method: 'POST' }) })
  const weeklyNow = useMutation({ mutationFn: () => api<{ results: Record<string, string> }>('/api/notifications/weekly', { method: 'POST' }) })
  const preview = useMutation({ mutationFn: () => api<NotificationPreview>('/api/notifications/preview') })

  const s = state.data
  const set = <K extends keyof NotificationConfig>(k: K, v: NotificationConfig[K]) => setCfg((c) => (c ? { ...c, [k]: v } : c))
  const dirty = !!(cfg && s && (JSON.stringify(body()) !== JSON.stringify(s.config)))

  return (
    <Card className="md:col-span-2">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Bell className="size-4 text-muted-foreground" /> Notifications
        </CardTitle>
        <CardDescription>
          After each collection run, a digest of what is new since the last message: vulnerabilities affecting your products (exploited, KEV or
          critical and not yet marked as handled), important news and cyberattacks. Nothing is sent when nothing is new; a failed run is always
          reported.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {state.isError && <Alert>{(state.error as Error).message}</Alert>}
        {s && cfg && (
          <>
            <div className="grid gap-3 md:grid-cols-2">
              <ChannelRow
                title="Microsoft Teams"
                checked={cfg.teams}
                onChange={(v) => set('teams', v)}
                configured={s.available.teams}
                envHint="TEAMS_WEBHOOK_URL"
              />
              <ChannelRow title="Email" checked={cfg.email} onChange={(v) => set('email', v)} configured={s.available.email} envHint="SMTP_HOST, SMTP_FROM, …">
                <div className="grid gap-1">
                  <Label htmlFor="notify-to" className="text-xs">
                    Recipients (comma separated)
                  </Label>
                  <Input id="notify-to" placeholder="it@example.com" value={recipients} onChange={(e) => setRecipients(e.target.value)} />
                </div>
              </ChannelRow>
            </div>
            <div className="grid gap-3 md:grid-cols-[1fr_auto] md:items-end">
              <div className="grid gap-1">
                <Label htmlFor="notify-portal" className="text-xs">
                  Portal address for links (optional)
                </Label>
                <Input id="notify-portal" placeholder="http://192.168.1.50:8000" value={cfg.portal_url} onChange={(e) => set('portal_url', e.target.value)} />
              </div>
              <div className="flex flex-wrap items-center gap-4 text-sm">
                <label className="flex items-center gap-2">
                  <Switch label="Include vulnerabilities" checked={cfg.vulnerabilities} onChange={(v) => set('vulnerabilities', v)} /> Vulnerabilities
                </label>
                <label className="flex items-center gap-2">
                  <Switch label="Include important news" checked={cfg.news} onChange={(v) => set('news', v)} /> Important news
                </label>
                <label className="flex items-center gap-2" title="New service incidents and major / action-required Message center posts (when the tenant is connected)">
                  <Switch label="Include Microsoft 365 tenant" checked={cfg.tenant ?? true} onChange={(v) => set('tenant', v)} /> M365 tenant
                </label>
                <label className="flex items-center gap-2">
                  Cyberattacks
                  <Select aria-label="Cyberattacks in the digest" value={cfg.incidents} onChange={(e) => set('incidents', e.target.value as NotificationConfig['incidents'])}>
                    <option value="dach">CH / DE / AT only</option>
                    <option value="all">All</option>
                    <option value="off">None</option>
                  </Select>
                </label>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-3 rounded-md border p-3 text-sm">
              <label className="flex items-center gap-2">
                <Switch label="Weekly management summary" checked={cfg.weekly ?? false} onChange={(v) => set('weekly', v)} /> Weekly management
                summary
              </label>
              <label className="flex items-center gap-2">
                <span className="text-muted-foreground">every</span>
                <Select
                  aria-label="Weekday of the weekly summary"
                  value={String(cfg.weekly_day ?? 0)}
                  disabled={!cfg.weekly}
                  onChange={(e) => set('weekly_day', Number(e.target.value))}
                >
                  {WEEKDAYS.map((d, k) => (
                    <option key={d} value={k}>
                      {d}
                    </option>
                  ))}
                </Select>
                <span className="text-muted-foreground">after the first run</span>
              </label>
              <Button
                size="sm"
                variant="outline"
                disabled={dirty || weeklyNow.isPending || s.active.length === 0}
                onClick={() => weeklyNow.mutate()}
              >
                <Send /> Send summary now
              </Button>
              <Link className="text-xs text-primary hover:underline" to="/report">
                Open the report
              </Link>
              {weeklyNow.data && (
                <span className="text-xs">
                  {Object.entries(weeklyNow.data.results)
                    .map(([ch, r]) => `${ch === 'teams' ? 'Teams' : 'Email'}: ${r === 'ok' ? 'sent ✓' : r}`)
                    .join(' · ')}
                </span>
              )}
              {weeklyNow.isError && <span className="text-xs text-destructive">{(weeklyNow.error as Error).message}</span>}
              {s.weekly_last && (
                <span className="w-full text-xs text-muted-foreground">
                  Last weekly summary {formatDateTime(s.weekly_last.at)} ({s.weekly_last.week})
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>
                {save.isPending ? 'Saving…' : 'Save'}
              </Button>
              <Button size="sm" variant="outline" disabled={dirty || test.isPending || s.active.length === 0} onClick={() => test.mutate()}>
                <Send /> Send test message
              </Button>
              <Button size="sm" variant="ghost" disabled={preview.isPending} onClick={() => preview.mutate()}>
                <Eye /> What would be sent now?
              </Button>
              <span className="text-xs text-muted-foreground">
                {s.active.length ? `Active: ${s.active.map((c) => (c === 'teams' ? 'Teams' : 'Email')).join(', ')}` : 'No channel active'}
              </span>
            </div>
            {save.isError && <Alert>{save.error instanceof ApiError ? save.error.message : 'Could not save.'}</Alert>}
            {test.isError && <Alert>{(test.error as Error).message}</Alert>}
            {test.data && (
              <Alert variant="info">
                {Object.entries(test.data.results).map(([ch, r]) => (
                  <div key={ch}>
                    {ch === 'teams' ? 'Teams' : 'Email'}: {r === 'ok' ? 'sent ✓' : r}
                  </div>
                ))}
              </Alert>
            )}
            {preview.data && (
              <Alert variant="info">
                Since {formatDateTime(preview.data.since)}: {preview.data.empty ? 'nothing new — no message would be sent.' : preview.data.headline}
                {!preview.data.empty && (
                  <ul className="mt-1 list-disc pl-5 text-xs">
                    {preview.data.vulnerabilities.slice(0, 5).map((v) => (
                      <li key={v.cve_id}>{v.cve_id}</li>
                    ))}
                    {preview.data.news.slice(0, 5).map((n) => (
                      <li key={n.title}>{n.title}</li>
                    ))}
                    {preview.data.incidents.slice(0, 5).map((i) => (
                      <li key={i.title}>{i.title}</li>
                    ))}
                  </ul>
                )}
              </Alert>
            )}
            {s.last && (
              <p className="text-xs text-muted-foreground">
                Last digest {formatDateTime(s.last.at)}: {s.last.skipped ?? s.last.headline}
                {Object.entries(s.last.channels).map(([ch, r]) => (
                  <span key={ch} className={r === 'ok' ? undefined : 'text-destructive'}>
                    {' '}
                    · {ch === 'teams' ? 'Teams' : 'Email'} {r === 'ok' ? '✓' : `failed: ${r}`}
                  </span>
                ))}
              </p>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
