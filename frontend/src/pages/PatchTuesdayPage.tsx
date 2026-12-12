import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CalendarDays, ListChecks, ShieldAlert, Skull, Wrench } from 'lucide-react'
import { Link, useSearchParams } from 'react-router'
import { EmptyState, PageHeader, Select, StatCard } from '@/components/common'
import { EpssBadge, ExploitBadges, SeverityBadge, TriageBadge } from '@/components/vuln'
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ApiError, api, isAdmin, type PatchRelease, type PatchReleaseDetail, type Rollout } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { formatDateTime } from '@/lib/utils'

/** Handled share of a product's CVEs as a meter with a text label (never colour alone). */
function Progress({ handled, inProgress, total }: { handled: number; inProgress: number; total: number }) {
  const pct = total ? (handled / total) * 100 : 0
  const pctWip = total ? (inProgress / total) * 100 : 0
  return (
    <div className="grid min-w-32 gap-1">
      <div
        className="flex h-2 overflow-hidden rounded-full bg-muted"
        role="meter"
        aria-valuemin={0}
        aria-valuemax={total}
        aria-valuenow={handled}
        aria-label={`${handled} of ${total} handled`}
      >
        <div className="h-full bg-success" style={{ width: `${pct}%` }} />
        {pctWip > 0 && <div className="ml-0.5 h-full bg-primary/60" style={{ width: `${pctWip}%` }} />}
      </div>
      <span className="text-xs text-muted-foreground tabular-nums">
        {handled} of {total} handled{inProgress > 0 && ` · ${inProgress} in progress`}
      </span>
    </div>
  )
}

/** One checklist item: the release's update is deployed to this product. */
function RolloutToggle({ release, productId, productName, rollout, canEdit }: { release: string; productId: number; productName: string; rollout: Rollout | null; canEdit: boolean }) {
  const qc = useQueryClient()
  const save = useMutation({
    mutationFn: (done: boolean) =>
      api<{ patched: number }>(`/api/patch-tuesday/${encodeURIComponent(release)}/rollouts/${productId}`, { method: 'PUT', json: { done } }),
    onSuccess: () => {
      for (const key of ['patch-release', 'patch-releases', 'vulnerabilities', 'dashboard']) void qc.invalidateQueries({ queryKey: [key] })
    },
  })
  const done = save.isPending ? !!save.variables : !!rollout
  return (
    <div className="grid min-w-28 gap-0.5">
      <label className="inline-flex items-center gap-2">
        <input
          type="checkbox"
          className="size-4 accent-primary"
          checked={done}
          disabled={!canEdit || save.isPending}
          onChange={(e) => save.mutate(e.target.checked)}
          aria-label={`Update rolled out to ${productName}`}
        />
        <span className={`whitespace-nowrap ${done ? 'font-medium text-success' : 'text-muted-foreground'}`}>{done ? 'Rolled out' : 'Not yet'}</span>
      </label>
      {rollout && !save.isPending && (
        <span className="text-xs text-muted-foreground">
          {rollout.done_by ?? 'system'} · {formatDateTime(rollout.done_at)}
        </span>
      )}
      {save.data && save.data.patched > 0 && <span className="text-xs text-success">{save.data.patched} CVEs marked patched</span>}
      {save.isError && <span className="text-xs text-destructive">{save.error instanceof ApiError ? save.error.message : 'Could not save.'}</span>}
    </div>
  )
}

export function PatchTuesdayPage() {
  const [params, setParams] = useSearchParams()
  const admin = isAdmin(useAuth().user)
  const releases = useQuery({ queryKey: ['patch-releases'], queryFn: () => api<PatchRelease[]>('/api/patch-tuesday') })
  const selected = params.get('release') ?? releases.data?.[0]?.release ?? null
  const detail = useQuery({
    queryKey: ['patch-release', selected],
    queryFn: () => api<PatchReleaseDetail>(`/api/patch-tuesday/${encodeURIComponent(selected!)}`),
    enabled: !!selected,
  })
  const d = detail.data
  const securityLink = (extra = '') =>
    `/security?release=${encodeURIComponent(selected ?? '')}&triage=open&triage=in_progress&triage=patched&triage=not_affected&triage=risk_accepted${extra}`

  return (
    <>
      <PageHeader
        title="Patch Tuesday"
        description="Microsoft's monthly security releases, seen through your monitored products: what to deploy and how far you are."
        actions={
          releases.data && releases.data.length > 0 ? (
            <Select aria-label="Release" value={selected ?? ''} onChange={(e) => setParams({ release: e.target.value }, { replace: true })}>
              {releases.data.map((r) => (
                <option key={r.release} value={r.release}>
                  {r.release} — {r.relevant} relevant / {r.total} CVEs{r.products > 0 ? ` · ${r.rolled_out}/${r.products} rolled out` : ''}
                </option>
              ))}
            </Select>
          ) : undefined
        }
      />
      {(releases.isError || detail.isError) && <Alert>Could not load the release: {((releases.error ?? detail.error) as Error).message}</Alert>}
      {releases.data && releases.data.length === 0 && (
        <EmptyState title="No Microsoft releases collected yet" icon={<CalendarDays className="size-6" />}>
          Releases come from the MSRC security update guide with every collection run (the last months set by MSRC_MONTHS, default 3).
        </EmptyState>
      )}

      {d && (
        <>
          <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4" aria-label="Release summary">
            <StatCard
              label="CVEs in this release"
              value={d.totals.cves}
              icon={<CalendarDays className="size-4" />}
              hint={`${d.totals.critical} critical · ${d.totals.exploited} exploited · ${d.totals.publicly_disclosed} publicly disclosed${d.released_at ? ` · ${formatDateTime(d.released_at)}` : ''}`}
            />
            <StatCard
              label="Affect your products"
              value={d.relevant.cves}
              icon={<ShieldAlert className="size-4" />}
              hint={
                <Link className="text-primary hover:underline" to={securityLink()}>
                  {d.relevant.critical} critical · open the list
                </Link>
              }
            />
            <StatCard
              label="Exploited & affecting you"
              value={d.relevant.exploited}
              tone={d.relevant.exploited > 0 ? 'destructive' : 'default'}
              icon={<Skull className="size-4" />}
              hint={
                d.relevant.exploited > 0 ? (
                  <Link className="text-primary hover:underline" to={securityLink('&exploited=true')}>
                    Patch these first
                  </Link>
                ) : undefined
              }
            />
            <Card className="grid gap-2 p-4">
              <div className="flex items-center justify-between text-sm text-muted-foreground">
                <span>Triage progress</span>
                <Wrench className="size-4" />
              </div>
              <Progress handled={d.relevant.handled} inProgress={d.relevant.in_progress} total={d.relevant.cves} />
              <span className="text-xs text-muted-foreground">{d.relevant.open} still open</span>
            </Card>
          </section>

          <Card>
            <CardHeader>
              <CardTitle className="flex flex-wrap items-center gap-2">
                <ListChecks className="size-4" /> Rollout checklist
                {d.checklist.products > 0 && (
                  <Badge variant={d.checklist.rolled_out === d.checklist.products ? 'success' : 'outline'}>
                    {d.checklist.rolled_out} of {d.checklist.products} rolled out
                  </Badge>
                )}
              </CardTitle>
              <CardDescription>
                What to deploy per product: the KB articles and fixed builds Microsoft lists for the variants in your inventory. Tick a product once
                the update is deployed. A CVE is marked patched when every product it affects is rolled out. Unticking does not reopen CVEs.
              </CardDescription>
            </CardHeader>
            <CardContent className="overflow-x-auto">
              {d.products.length === 0 ? (
                <p className="text-sm text-muted-foreground">None of your monitored products is affected by this release.</p>
              ) : (
                <table className="w-full text-sm">
                  <thead className="text-left text-xs text-muted-foreground">
                    <tr className="border-b">
                      <th className="py-2 pr-3 font-medium">Rolled out</th>
                      <th className="py-2 pr-3 font-medium">Product</th>
                      <th className="py-2 pr-3 font-medium">CVEs</th>
                      <th className="py-2 pr-3 font-medium">Highest</th>
                      <th className="py-2 pr-3 font-medium">Progress</th>
                      <th className="py-2 font-medium">KB / fixed build</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y">
                    {d.products.map((p) => (
                      <tr key={p.product_id} className="align-top">
                        <td className="py-2 pr-3">
                          <RolloutToggle release={d.release} productId={p.product_id} productName={p.product_name} rollout={p.rollout} canEdit={admin} />
                        </td>
                        <td className="py-2 pr-3">
                          <Link className="font-medium hover:underline" to={`${securityLink()}&product_id=${p.product_id}`}>
                            {p.product_name}
                          </Link>
                          {!p.confirmed && <div className="text-xs text-muted-foreground">potential — add deployed versions to confirm</div>}
                        </td>
                        <td className="py-2 pr-3 tabular-nums">
                          {p.cves}
                          {p.exploited > 0 && (
                            <Badge variant="destructive" className="ml-1.5">
                              {p.exploited} exploited
                            </Badge>
                          )}
                        </td>
                        <td className="py-2 pr-3">
                          <SeverityBadge severity={p.max_severity} />
                        </td>
                        <td className="py-2 pr-3">
                          <Progress handled={p.handled} inProgress={p.in_progress} total={p.cves} />
                        </td>
                        <td className="py-2 text-xs">
                          <div className="flex flex-wrap gap-1">
                            {p.kb_articles.map((kb) => (
                              <Badge key={kb} variant="outline">
                                {kb}
                              </Badge>
                            ))}
                            {p.kb_articles.length === 0 && <span className="text-muted-foreground">no KB listed (cloud service or other update channel)</span>}
                          </div>
                          {p.fixed_builds.length > 0 && <div className="mt-1 font-mono text-muted-foreground">{p.fixed_builds.join(', ')}</div>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>

          {d.vulnerabilities.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>CVEs affecting your products ({d.relevant.cves})</CardTitle>
              </CardHeader>
              <CardContent>
                <ul className="divide-y">
                  {d.vulnerabilities.map((v) => (
                    <li key={v.cve_id} className="flex flex-wrap items-center gap-2 py-2 first:pt-0 last:pb-0">
                      <Link
                        to={`/security?q=${v.cve_id}&confidence=confirmed&confidence=potential&triage=open&triage=in_progress&triage=patched&triage=not_affected&triage=risk_accepted`}
                        className="font-mono text-sm font-semibold hover:underline"
                      >
                        {v.cve_id}
                      </Link>
                      <TriageBadge triage={v.triage === 'open' ? null : { status: v.triage, note: '', updated_at: '', updated_by: null }} />
                      <SeverityBadge severity={v.severity} score={v.cvss_score} />
                      <ExploitBadges exploited={v.exploited} isKev={v.is_kev} disclosed={v.publicly_disclosed} />
                      <EpssBadge score={v.epss_score} />
                      <span className="min-w-0 flex-1 text-sm">{v.title}</span>
                      <span className="text-xs text-muted-foreground">{v.products.join(', ')}</span>
                    </li>
                  ))}
                </ul>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </>
  )
}
