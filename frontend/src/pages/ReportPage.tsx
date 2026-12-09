import { useQuery } from '@tanstack/react-query'
import { ChevronLeft, ChevronRight, Printer } from 'lucide-react'
import { type ReactNode, useEffect } from 'react'
import { Link, useSearchParams } from 'react-router'
import { PageHeader } from '@/components/common'
import { TimeRangeFilter } from '@/components/TimeRangeFilter'
import { SeverityBadge, TRIAGE } from '@/components/vuln'
import { Button } from '@/components/ui/button'
import { Alert, Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { api, type WeeklyReport } from '@/lib/api'
import { withRange } from '@/lib/timeRange'
import { formatDateTime, safeHref } from '@/lib/utils'

const KIND: Record<string, string> = { breach: 'data breach', ransomware: 'ransomware claim', attack: 'attack report' }

function shift(day: string, days: number): string {
  const d = new Date(`${day}T12:00:00Z`)
  d.setUTCDate(d.getUTCDate() + days)
  return d.toISOString().slice(0, 10)
}

function Figure({ label, value, before, since }: { label: string; value: number | null | undefined; before?: number | null; since?: string | null }) {
  const diff = value != null && before != null ? value - before : null
  return (
    <div className="rounded-md border p-3 print-plain">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-xl font-semibold tabular-nums">{value ?? '—'}</div>
      {diff !== null && (
        <div className="text-xs text-muted-foreground">
          {diff === 0 ? 'unchanged' : `${diff > 0 ? '+' : '−'}${Math.abs(diff)}`} vs. {since ?? 'the start'}
        </div>
      )}
    </div>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card className="print-plain">
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent className="text-sm">{children}</CardContent>
    </Card>
  )
}

export function ReportPage() {
  const [params, setParams] = useSearchParams()
  // links in the weekly message use ?end=YYYY-MM-DD (the seven days ending that day)
  const legacyEnd = /^\d{4}-\d{2}-\d{2}$/.test(params.get('end') ?? '') ? params.get('end') : null
  useEffect(() => {
    if (legacyEnd) setParams({ range: 'custom', from: shift(legacyEnd, -6), to: legacyEnd }, { replace: true })
  }, [legacyEnd, setParams])
  const frame = withRange(params, 'from', 'to', '7d')
  const query = new URLSearchParams()
  for (const k of ['from', 'to']) if (frame.get(k)) query.set(k, frame.get(k) ?? '')
  const q = useQuery({
    queryKey: ['report', query.toString()],
    queryFn: () => api<WeeklyReport>(`/api/reports/summary?${query.toString()}`),
    enabled: !legacyEnd,
  })
  const r = q.data
  const v = r?.vulnerabilities
  const weekly = r?.days === 7
  const unit = weekly ? 'week' : 'period'
  // previous / next time frame of the same length
  const go = (dir: -1 | 1) =>
    r && setParams({ range: 'custom', from: shift(r.from, dir * r.days), to: shift(r.to, dir * r.days) }, { replace: true })

  return (
    <>
      <PageHeader
        title={r ? `${weekly ? 'Weekly security summary' : 'Security summary'} ${r.from} – ${r.to}` : 'Security summary'}
        description={r ? `Generated ${formatDateTime(r.generated_at)} from the Microsoft Intelligence Portal.` : undefined}
        actions={
          <div className="no-print flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={() => go(-1)} disabled={!r}>
              <ChevronLeft /> Previous {unit}
            </Button>
            <Button variant="outline" size="sm" onClick={() => go(1)} disabled={!r || r.current}>
              Next {unit} <ChevronRight />
            </Button>
            <Button size="sm" onClick={() => window.print()} disabled={!r}>
              <Printer /> Print / save as PDF
            </Button>
          </div>
        }
      />
      <div className="no-print flex flex-wrap items-center gap-2">
        <TimeRangeFilter fromKey="from" toKey="to" defaultPreset="7d" allowAll={false} label="Report period" />
        {r && <span className="text-xs text-muted-foreground">· {r.days} days</span>}
      </div>
      {q.isError && <Alert>Could not build the report: {(q.error as Error).message}</Alert>}
      {r && v && (
        <>
          {!r.current && (
            <Alert variant="info" className="no-print">
              A past {unit}: current figures come from that day's recorded snapshot (if any); the list of open vulnerabilities is only part of the
              report for a time frame that ends today.
            </Alert>
          )}
          <Section title="Key points">
            <ul className="grid list-disc gap-1 pl-5">
              {r.highlights.map((h) => (
                <li key={h}>{h}</li>
              ))}
            </ul>
          </Section>

          <Section title="Vulnerabilities affecting your products">
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
              <Figure label="Open" value={v.now?.open} before={v.before?.open} since={v.before_day} />
              <Figure label="Critical & open" value={v.now?.critical_open} before={v.before?.critical_open} since={v.before_day} />
              <Figure label="Exploited & open" value={v.now?.exploited_open} before={v.before?.exploited_open} since={v.before_day} />
              <Figure label="Overdue" value={r.sla_enabled ? v.now?.overdue : null} before={v.before?.overdue} since={v.before_day} />
              <Figure label="Due within 7 days" value={v.due_7d} />
              <Figure label="EPSS ≥ 10 %" value={v.now?.high_epss} before={v.before?.high_epss} since={v.before_day} />
            </div>
            <p className="mt-3">
              {weekly ? 'This week' : 'In this period'}: <strong>{v.new_relevant}</strong> new ({(['critical', 'high', 'medium', 'low'] as const)
                .filter((s) => v.new_by_severity[s])
                .map((s) => `${v.new_by_severity[s]} ${s}`)
                .join(', ') || 'none'}
              {v.new_exploited ? `; ${v.new_exploited} exploited` : ''}) · closed: {v.decided.patched} patched, {v.decided.not_affected} not affected,{' '}
              {v.decided.risk_accepted} risk accepted.
            </p>
            {v.top_open.length > 0 && (
              <div className="mt-3 overflow-x-auto">
                <h4 className="mb-1 font-medium">Highest-risk open vulnerabilities</h4>
                <table className="w-full text-xs">
                  <thead className="text-left text-muted-foreground">
                    <tr className="border-b">
                      <th className="py-1 pr-2 font-medium">CVE</th>
                      <th className="py-1 pr-2 font-medium">Severity</th>
                      <th className="py-1 pr-2 font-medium">Exploited</th>
                      <th className="py-1 pr-2 font-medium">EPSS</th>
                      <th className="py-1 pr-2 font-medium">Due</th>
                      <th className="py-1 pr-2 font-medium">Status</th>
                      <th className="py-1 font-medium">Products</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y">
                    {v.top_open.map((c) => (
                      <tr key={c.cve_id} className="align-top">
                        <td className="py-1 pr-2">
                          <Link className="font-mono font-semibold hover:underline" to={`/security?q=${c.cve_id}`}>
                            {c.cve_id}
                          </Link>
                          <div className="max-w-72 text-muted-foreground">{c.title}</div>
                        </td>
                        <td className="py-1 pr-2">
                          <SeverityBadge severity={c.severity} score={c.cvss_score} />
                        </td>
                        <td className="py-1 pr-2">{c.is_kev ? 'yes (KEV)' : c.exploited ? 'yes' : 'no'}</td>
                        <td className="py-1 pr-2 tabular-nums">{c.epss_score != null ? `${(c.epss_score * 100).toFixed(1)} %` : '—'}</td>
                        <td className="py-1 pr-2 tabular-nums">{c.due_date ?? '—'}</td>
                        <td className="py-1 pr-2">{TRIAGE[c.triage].label}</td>
                        <td className="py-1">{c.products.join(', ')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>

          {r.patch_tuesday && (
            <Section title={`Patch Tuesday ${r.patch_tuesday.release}`}>
              {r.patch_tuesday.relevant
                ? `${r.patch_tuesday.handled} of ${r.patch_tuesday.relevant} CVEs affecting your products handled, ${r.patch_tuesday.in_progress} in progress${r.patch_tuesday.exploited ? `, ${r.patch_tuesday.exploited} exploited` : ''}.`
                : 'No CVE of this release affects your monitored products.'}
            </Section>
          )}

          {r.tenant && (
            <Section title="Microsoft 365 tenant">
              <p>
                {r.tenant.active_incidents} active service incident{r.tenant.active_incidents === 1 ? '' : 's'} · {r.tenant.new_incidents} new {weekly ? 'this week' : 'in this period'} ·{' '}
                {r.tenant.major_changes} major change{r.tenant.major_changes === 1 ? '' : 's'} announced.
              </p>
              {r.tenant.action_required.length > 0 && (
                <ul className="mt-2 grid gap-1">
                  {r.tenant.action_required.map((a) => (
                    <li key={a.external_id}>
                      <span className="font-mono text-xs">{a.external_id}</span> {a.title} — act by {a.action_required_by.slice(0, 10)}
                    </li>
                  ))}
                </ul>
              )}
            </Section>
          )}

          <Section title="Cyberattacks">
            <p>
              {r.incidents.total} reported {weekly ? 'this week' : 'in this period'} ({r.incidents.breaches} breaches, {r.incidents.ransomware} ransomware claims — unverified), {r.incidents.dach}{' '}
              in Switzerland, Germany or Austria.
            </p>
            {r.incidents.dach_list.length > 0 && (
              <ul className="mt-2 grid gap-1">
                {r.incidents.dach_list.map((i) => (
                  <li key={i.url}>
                    <a className="hover:underline" href={safeHref(i.url)} target="_blank" rel="noreferrer noopener">
                      {i.title}
                    </a>{' '}
                    <span className="text-muted-foreground">
                      ({i.country}, {KIND[i.kind] ?? i.kind}, {i.disclosed_at.slice(0, 10)})
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Section>

          {r.news.length > 0 && (
            <Section title="Important Microsoft news">
              <ul className="grid gap-2">
                {r.news.map((n) => (
                  <li key={n.url}>
                    <a className="font-medium hover:underline" href={safeHref(n.url)} target="_blank" rel="noreferrer noopener">
                      {n.title}
                    </a>{' '}
                    <span className="text-xs text-muted-foreground">· {n.source}</span>
                    {n.ai_summary ? (
                      <p className="text-xs text-muted-foreground">
                        <span className="font-medium">AI summary:</span> {n.ai_summary}
                      </p>
                    ) : (
                      n.summary && <p className="text-xs text-muted-foreground">{n.summary}</p>
                    )}
                  </li>
                ))}
              </ul>
            </Section>
          )}

          <Section title="Operations">
            {r.operations.runs} collection run{r.operations.runs === 1 ? '' : 's'}
            {r.operations.failed ? `, ${r.operations.failed} failed` : ''}
            {r.operations.partial ? `, ${r.operations.partial} partly failed` : ''}. Last backup:{' '}
            {r.operations.backup.recorded ? `${formatDateTime(r.operations.backup.at)}${r.operations.backup.stale ? ' (older than expected)' : ''}` : 'none recorded'}.
          </Section>
        </>
      )}
    </>
  )
}
