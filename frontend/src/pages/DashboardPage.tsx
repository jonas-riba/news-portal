import { useQuery } from '@tanstack/react-query'
import { Activity, AlarmClock, AlertTriangle, Bell, Building2, CalendarClock, CheckCircle2, Cpu, Gauge, Newspaper, ShieldAlert, Siren, Skull } from 'lucide-react'
import { Link } from 'react-router'
import { AttentionCard } from '@/components/Attention'
import { CategoryBadges, ImportanceBadge, PageHeader, RunNowButton, RunStatusBadge, StatCard } from '@/components/common'
import { IncidentCard } from '@/components/incident'
import { BackupBadge } from '@/components/MaintenanceCards'
import { SeverityBadge } from '@/components/vuln'
import { Alert, Badge, Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { api, type Dashboard, type SystemStatus } from '@/lib/api'
import { formatDateTime, relativeTime, safeHref } from '@/lib/utils'

export function DashboardPage() {
  const q = useQuery({ queryKey: ['dashboard'], queryFn: () => api<Dashboard>('/api/dashboard'), refetchInterval: 30_000 })
  const sys = useQuery({ queryKey: ['system-status'], queryFn: () => api<SystemStatus>('/api/system/status'), refetchInterval: 60_000 })
  const d = q.data
  const c = d?.collection
  const vu = d?.vulnerabilities

  return (
    <>
      <PageHeader title="Dashboard" description="Microsoft news and security intelligence at a glance." actions={<RunNowButton />} />
      {q.isError && <Alert>Could not load the dashboard: {(q.error as Error).message}</Alert>}
      <AttentionCard />

      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4" aria-label="News">
        <StatCard label="New articles today" value={d?.news.new_today ?? '…'} icon={<Newspaper className="size-4" />} />
        <StatCard
          label="Unread articles"
          value={d?.news.unread ?? '…'}
          icon={<Bell className="size-4" />}
          hint={d ? <Link className="text-primary hover:underline" to="/news?status=unread">Open unread</Link> : undefined}
        />
        <StatCard
          label="Important & unread"
          value={d?.news.important_unread ?? '…'}
          tone={d && d.news.important_unread > 0 ? 'warning' : 'default'}
          icon={<AlertTriangle className="size-4" />}
          hint={d ? <Link className="text-primary hover:underline" to="/news?status=unread&importance=critical&importance=high">Review</Link> : undefined}
        />
        <StatCard
          label="Last successful collection"
          value={c?.last_success ? relativeTime(c.last_success.finished_at) : d ? 'Never' : '…'}
          tone="muted"
          icon={<CheckCircle2 className="size-4" />}
          hint={c?.last_success ? formatDateTime(c.last_success.finished_at) : undefined}
        />
      </section>

      <section className="grid gap-4 sm:grid-cols-3" aria-label="Vulnerabilities">
        <StatCard
          label="New vulnerabilities today"
          value={vu?.new_today ?? '…'}
          icon={<ShieldAlert className="size-4" />}
          hint={vu ? <Link className="text-primary hover:underline" to="/security?sort=newest">{vu.new_7d} in the last 7 days</Link> : undefined}
        />
        <StatCard
          label="Critical (last 30 days)"
          value={vu?.critical_30d ?? '…'}
          tone={vu && vu.critical_30d > 0 ? 'destructive' : 'default'}
          icon={<Siren className="size-4" />}
          hint={vu ? <Link className="text-primary hover:underline" to="/security?severity=critical">Review</Link> : undefined}
        />
        <StatCard
          label="Known exploited (12 months)"
          value={vu?.exploited ?? '…'}
          tone={vu && vu.exploited > 0 ? 'destructive' : 'default'}
          icon={<Skull className="size-4" />}
          hint={
            vu ? (
              <Link className="text-primary hover:underline" to="/security?exploited=true">
                {vu.exploited_unconfirmed > 0 ? `+${vu.exploited_unconfirmed} unconfirmed · review` : 'Review'}
              </Link>
            ) : undefined
          }
        />
      </section>
      {vu && (
        <section className="grid gap-4 sm:grid-cols-3" aria-label="Remediation">
          <StatCard
            label="Overdue"
            value={vu.overdue ?? 'off'}
            tone={vu.overdue ? 'destructive' : vu.overdue === null ? 'muted' : 'default'}
            icon={<AlarmClock className="size-4" />}
            hint={
              vu.overdue === null ? (
                <Link className="text-primary hover:underline" to="/settings">
                  Due dates are switched off
                </Link>
              ) : (
                <Link className="text-primary hover:underline" to="/security?due=overdue&sort=due">
                  Review overdue
                </Link>
              )
            }
          />
          <StatCard
            label="Due within 7 days"
            value={vu.due_7d ?? 'off'}
            tone={vu.due_7d ? 'warning' : vu.due_7d === null ? 'muted' : 'default'}
            icon={<CalendarClock className="size-4" />}
            hint={
              vu.due_7d !== null ? (
                <Link className="text-primary hover:underline" to="/security?due=week&sort=due">
                  Plan
                </Link>
              ) : undefined
            }
          />
          <StatCard
            label="Likely exploited soon (EPSS ≥ 10 %)"
            value={vu.high_epss}
            tone={vu.high_epss > 0 ? 'warning' : 'default'}
            icon={<Gauge className="size-4" />}
            hint={
              <Link className="text-primary hover:underline" to="/security?min_epss=0.1&sort=epss">
                Review
              </Link>
            }
          />
        </section>
      )}
      <p className="-mt-3 text-xs text-muted-foreground">
        Vulnerability counts include only CVEs matched to your monitored products as confirmed or potential;
        CVEs you marked as patched, not affected or risk accepted are not counted.
        {vu && vu.in_progress > 0 && (
          <>
            {' '}
            <Link className="text-primary hover:underline" to="/security?triage=in_progress">
              {vu.in_progress} in progress
            </Link>
            .
          </>
        )}
      </p>
      {d?.tenant?.has_data && (
        <section className="grid gap-4 sm:grid-cols-3" aria-label="Microsoft 365 tenant">
          <StatCard
            label="Active M365 service incidents"
            value={d.tenant.active_incidents}
            tone={d.tenant.active_incidents > 0 ? 'destructive' : 'default'}
            icon={<Activity className="size-4" />}
            hint={
              <Link className="text-primary hover:underline" to="/tenant?active=true">
                {d.tenant.active_advisories} advisor{d.tenant.active_advisories === 1 ? 'y' : 'ies'} · Service health
              </Link>
            }
          />
          <StatCard
            label="Message center: action required (30 days)"
            value={d.tenant.action_required_30d}
            tone={d.tenant.action_required_30d > 0 ? 'warning' : 'default'}
            icon={<Building2 className="size-4" />}
            hint={
              <Link className="text-primary hover:underline" to="/tenant?kind=message&action=true&sort=action">
                {d.tenant.major_changes_30d} major change{d.tenant.major_changes_30d === 1 ? '' : 's'} recently · open
              </Link>
            }
          />
          <StatCard
            label="CVEs on your devices (Defender)"
            value={d.tenant.exposed_cves}
            icon={<ShieldAlert className="size-4" />}
            hint={
              <Link className="text-primary hover:underline" to="/security?exposed=true">
                Open the list
              </Link>
            }
          />
        </section>
      )}

      {vu && vu.latest_exploited.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Exploited vulnerabilities affecting your products</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="divide-y">
              {vu.latest_exploited.map((v) => (
                <li key={v.cve_id} className="flex flex-wrap items-center gap-2 py-2 first:pt-0 last:pb-0">
                  <Link to={`/security?q=${v.cve_id}&confidence=confirmed&confidence=potential&confidence=unconfirmed`} className="font-mono text-sm font-semibold hover:underline">
                    {v.cve_id}
                  </Link>
                  <SeverityBadge severity={v.severity} score={v.cvss_score} />
                  {v.is_kev && <Badge variant="destructive">KEV</Badge>}
                  <span className="min-w-0 flex-1 text-sm">{v.title}</span>
                  {v.kev_due_date && <span className="text-xs text-muted-foreground">CISA due {v.kev_due_date}</span>}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}

      {d && (
        <Card>
          <CardHeader className="flex-row flex-wrap items-baseline justify-between gap-2">
            <CardTitle>Latest cyberattacks</CardTitle>
            <span className="text-xs text-muted-foreground">
              Last 7 days: {d.incidents.last_7d} entries · {d.incidents.ransomware_7d} ransomware claims ·{' '}
              <Link className="text-primary hover:underline" to="/cyberattacks?dach=true">
                {d.incidents.dach_7d} in CH/DE/AT
              </Link>
            </span>
          </CardHeader>
          <CardContent>
            {d.incidents.latest.length === 0 ? (
              <p className="text-sm text-muted-foreground">Nothing collected yet.</p>
            ) : (
              <ul className="divide-y">
                {d.incidents.latest.map((i) => (
                  <li key={i.id} className="py-3 first:pt-0 last:pb-0">
                    <IncidentCard i={i} />
                  </li>
                ))}
              </ul>
            )}
            <Link to="/cyberattacks" className="mt-3 inline-block text-sm text-primary hover:underline">
              All cyberattacks →
            </Link>
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Important unread news</CardTitle>
          </CardHeader>
          <CardContent>
            {d && d.latest_important.length === 0 && <p className="text-sm text-muted-foreground">Nothing important waiting — well done.</p>}
            <ul className="divide-y">
              {d?.latest_important.map((a) => (
                <li key={a.id} className="flex flex-col gap-1.5 py-3 first:pt-0 last:pb-0">
                  <a href={safeHref(a.url)} target="_blank" rel="noreferrer noopener" className="font-medium hover:text-primary hover:underline">
                    {a.title}
                  </a>
                  <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                    <ImportanceBadge value={a.importance} />
                    <CategoryBadges categories={a.categories} max={3} />
                    <span>
                      {a.source_name} · {formatDateTime(a.published_at)}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
            {d && (
              <Link to="/news" className="mt-3 inline-block text-sm text-primary hover:underline">
                All news →
              </Link>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Collection status</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-3 text-sm">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-2 text-muted-foreground">
                <Cpu className="size-4" /> Worker
              </span>
              {c ? c.worker.online ? <Badge variant="success">Online</Badge> : <Badge variant="destructive">Offline</Badge> : '…'}
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">Last run</span>
              {c?.last_run ? (
                <Link to="/collection" className="flex items-center gap-2 hover:underline">
                  #{c.last_run.id} <RunStatusBadge status={c.last_run.status} />
                </Link>
              ) : (
                <span>—</span>
              )}
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">Sources with errors</span>
              {c ? (
                c.failing_sources > 0 ? (
                  <Link to="/sources" className="text-destructive hover:underline">
                    {c.failing_sources}
                  </Link>
                ) : (
                  <span>0</span>
                )
              ) : (
                '…'
              )}
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-2 text-muted-foreground">
                <CalendarClock className="size-4" /> Next scheduled
              </span>
              <span>{c ? formatDateTime(c.next_scheduled_at) : '…'}</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">Last backup</span>
              {sys.data ? (
                <Link to="/settings" className="hover:underline">
                  <BackupBadge b={sys.data.backup} />
                </Link>
              ) : (
                '…'
              )}
            </div>
            {c && <p className="text-xs text-muted-foreground">Schedule: {c.schedule}</p>}
            {c?.last_run?.error_summary && <Alert>{c.last_run.error_summary}</Alert>}
          </CardContent>
        </Card>
      </div>
    </>
  )
}
