import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { ExternalLink, RefreshCw, Search, X } from 'lucide-react'
import { type FormEvent, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router'
import { EmptyState, PageHeader, Select } from '@/components/common'
import { ConfidenceBadge, ExploitBadges, SeverityBadge } from '@/components/vuln'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card } from '@/components/ui/card'
import { Input } from '@/components/ui/form'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/overlay'
import { api, type Product, type VulnDetail, type VulnPage } from '@/lib/api'
import { cn, formatDateTime, safeHref } from '@/lib/utils'

const PAGE_SIZE = 25

function toggle(list: string[], v: string) {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v]
}

function Chip({ on, onClick, children }: { on: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onClick}
      className={cn('rounded-full border px-2.5 py-0.5 text-xs transition-colors', on ? 'border-primary bg-primary/12 text-primary' : 'hover:bg-accent')}
    >
      {children}
    </button>
  )
}

function VulnDetailDialog({ cve, onClose }: { cve: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ['vulnerability', cve], queryFn: () => api<VulnDetail>(`/api/vulnerabilities/${cve}`) })
  const v = q.data
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[90dvh] max-w-3xl overflow-y-auto">
        <div className="grid gap-1 pr-6">
          <DialogTitle className="font-mono">{cve}</DialogTitle>
          <DialogDescription>{v?.title ?? 'Loading…'}</DialogDescription>
        </div>
        {q.isError && <Alert>{(q.error as Error).message}</Alert>}
        {v && (
          <div className="grid gap-4 text-sm">
            <div className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={v.severity} score={v.cvss_score} />
              {v.msrc_severity && <Badge variant="outline">MSRC: {v.msrc_severity}</Badge>}
              {v.impact && <Badge variant="outline">{v.impact}</Badge>}
              <ExploitBadges exploited={v.exploited} isKev={v.is_kev} disclosed={v.publicly_disclosed} />
              {v.has_patch ? <Badge variant="success">Patch available</Badge> : <Badge variant="outline">No patch listed</Badge>}
            </div>
            {v.is_kev && (
              <Alert>
                Known exploited (CISA KEV) since {v.kev_date_added} — federal remediation due {v.kev_due_date}. Ransomware use: {v.kev_ransomware}.
                {v.kev_required_action && <div className="mt-1">Required action: {v.kev_required_action}</div>}
              </Alert>
            )}
            {v.description && <p className="whitespace-pre-line text-muted-foreground">{v.description}</p>}
            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs">
              <dt className="text-muted-foreground">Published</dt>
              <dd>{formatDateTime(v.published_at)}</dd>
              <dt className="text-muted-foreground">Last modified</dt>
              <dd>{formatDateTime(v.last_modified_at)}</dd>
              {v.cvss_vector && (
                <>
                  <dt className="text-muted-foreground">CVSS {v.cvss_version}</dt>
                  <dd className="font-mono break-all">{v.cvss_vector}</dd>
                </>
              )}
              {v.cwes.length > 0 && (
                <>
                  <dt className="text-muted-foreground">Weakness</dt>
                  <dd>{v.cwes.join(', ')}</dd>
                </>
              )}
              <dt className="text-muted-foreground">Sources</dt>
              <dd>{v.sources.map((s) => s.toUpperCase()).join(', ')}</dd>
            </dl>

            <section>
              <h4 className="mb-1.5 font-medium">Your products</h4>
              {v.matches.length === 0 && <p className="text-muted-foreground">Not matched to the inventory.</p>}
              <ul className="grid gap-2">
                {v.matches.map((m) => (
                  <li key={m.product_id} className="rounded-md border p-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{m.product_name}</span>
                      <ConfidenceBadge value={m.confidence} />
                      {m.matched_versions.length > 0 && <span className="text-xs">affected: {m.matched_versions.join(', ')}</span>}
                    </div>
                    <ul className="mt-1 list-disc pl-5 text-xs text-muted-foreground">
                      {m.reasons?.map((r) => (
                        <li key={r}>{r}</li>
                      ))}
                    </ul>
                  </li>
                ))}
              </ul>
            </section>

            {v.patches.length > 0 && (
              <section>
                <h4 className="mb-1.5 font-medium">Patches</h4>
                <ul className="grid gap-1 text-xs">
                  {v.patches.map((p, i) => (
                    <li key={i}>
                      {p.url ? (
                        <a className="text-primary hover:underline" href={safeHref(p.url)} target="_blank" rel="noreferrer noopener">
                          {p.kb ?? p.type}
                        </a>
                      ) : (
                        (p.kb ?? p.type)
                      )}
                      {p.fixed_build && <span className="text-muted-foreground"> · fixed build {p.fixed_build}</span>}
                    </li>
                  ))}
                </ul>
              </section>
            )}
            {v.mitigations && (
              <section>
                <h4 className="mb-1.5 font-medium">Mitigations & workarounds</h4>
                <p className="whitespace-pre-line text-xs text-muted-foreground">{v.mitigations}</p>
              </section>
            )}

            <section>
              <h4 className="mb-1.5 font-medium">Affected products and versions ({v.affected.length})</h4>
              <div className="max-h-56 overflow-y-auto rounded-md border">
                <table className="w-full text-xs">
                  <tbody className="divide-y">
                    {v.affected.slice(0, 200).map((a, i) => (
                      <tr key={i} className="align-top">
                        <td className="px-2 py-1 text-muted-foreground uppercase">{a.source}</td>
                        <td className="px-2 py-1 break-all">{a.product ?? a.cpe}</td>
                        <td className="px-2 py-1">
                          {Object.entries(a.versions)
                            .map(([k, val]) => `${k.replace('version_', '').replace('_', ' ')} ${val}`)
                            .join(', ')}
                          {a.fixed_build && `fixed in ${a.fixed_build}`}
                          {a.kb_articles.length > 0 && ` (${a.kb_articles.join(', ')})`}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            {v.history.length > 0 && (
              <section>
                <h4 className="mb-1.5 font-medium">Change history</h4>
                <ul className="grid gap-1 text-xs">
                  {v.history.map((h, i) => (
                    <li key={i}>
                      <span className="text-muted-foreground">
                        {formatDateTime(h.changed_at)} · {h.source.toUpperCase()}:
                      </span>{' '}
                      {'created' in h.changes
                        ? 'first collected'
                        : Object.entries(h.changes as Record<string, { old: unknown; new: unknown }>)
                            .map(([f, c]) => `${f}: ${String(c.old)} → ${String(c.new)}`)
                            .join('; ')}
                    </li>
                  ))}
                </ul>
              </section>
            )}

            <section className="flex flex-wrap gap-3 text-xs">
              {Object.entries(v.links).map(([k, url]) => (
                <a key={k} href={safeHref(url)} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-primary hover:underline">
                  {k.toUpperCase()} advisory <ExternalLink className="size-3" />
                </a>
              ))}
            </section>
            {v.references.length > 0 && (
              <details className="text-xs">
                <summary className="cursor-pointer text-muted-foreground">References ({v.references.length})</summary>
                <ul className="mt-1 grid gap-0.5">
                  {v.references.map((r) => (
                    <li key={r.url} className="truncate">
                      <a className="text-primary hover:underline" href={safeHref(r.url)} target="_blank" rel="noreferrer noopener">
                        {r.url}
                      </a>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

export function SecurityPage() {
  const [params, setParams] = useSearchParams()
  const [search, setSearch] = useState(params.get('q') ?? '')
  const [open, setOpen] = useState<string | null>(null)
  useEffect(() => setSearch(params.get('q') ?? ''), [params])
  const set = (key: string, value: string | string[] | null) => {
    const next = new URLSearchParams(params)
    next.delete(key)
    if (Array.isArray(value)) value.forEach((v) => next.append(key, v))
    else if (value) next.set(key, value)
    next.delete('page')
    setParams(next, { replace: true })
  }
  const confidence = params.has('confidence') ? params.getAll('confidence') : ['confirmed', 'potential']
  const severity = params.getAll('severity')
  const page = Number(params.get('page') ?? '1')

  const query = new URLSearchParams(params)
  query.delete('confidence')
  confidence.forEach((c) => query.append('confidence', c))
  query.set('page_size', String(PAGE_SIZE))
  const vulns = useQuery({
    queryKey: ['vulnerabilities', query.toString()],
    queryFn: () => api<VulnPage>(`/api/vulnerabilities?${query.toString()}`),
    placeholderData: keepPreviousData,
  })
  const products = useQuery({ queryKey: ['products'], queryFn: () => api<Product[]>('/api/products') })

  function onSearch(e: FormEvent) {
    e.preventDefault()
    set('q', search.trim() || null)
  }

  const data = vulns.data
  const totalPages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1
  const anyFilter = [...params.keys()].some((k) => k !== 'page')

  return (
    <>
      <PageHeader
        title="Security & Vulnerabilities"
        description="CVEs from MSRC, NVD and CISA KEV that match your monitored products."
      />
      <Card className="grid gap-3 p-4">
        <form onSubmit={onSearch} className="flex gap-2" role="search">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input aria-label="Search vulnerabilities" placeholder="CVE ID or title…" className="pl-8" value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
          <Button type="submit" variant="secondary">
            Search
          </Button>
        </form>
        <div className="flex flex-wrap items-center gap-2">
          <Select aria-label="Product" value={params.get('product_id') ?? ''} onChange={(e) => set('product_id', e.target.value || null)}>
            <option value="">All products</option>
            {products.data?.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </Select>
          <Select aria-label="Sort" value={params.get('sort') ?? 'risk'} onChange={(e) => set('sort', e.target.value === 'risk' ? null : e.target.value)}>
            <option value="risk">Highest risk first</option>
            <option value="newest">Newest first</option>
            <option value="cvss">Highest CVSS first</option>
          </Select>
          <label className="flex items-center gap-1.5 text-sm">
            <span className="text-muted-foreground">Published from</span>
            <Input type="date" className="w-auto" value={params.get('published_from') ?? ''} onChange={(e) => set('published_from', e.target.value || null)} />
          </label>
          <Button variant={params.get('exploited') === 'true' ? 'default' : 'outline'} size="sm" onClick={() => set('exploited', params.get('exploited') === 'true' ? null : 'true')}>
            Exploited only
          </Button>
          {anyFilter && (
            <Button variant="ghost" size="sm" onClick={() => setParams(new URLSearchParams(), { replace: true })}>
              <X /> Clear filters
            </Button>
          )}
        </div>
        <div className="flex flex-wrap gap-1.5" aria-label="Confidence and severity filters">
          {(['confirmed', 'potential', 'unconfirmed'] as const).map((c) => (
            <Chip key={c} on={confidence.includes(c)} onClick={() => set('confidence', toggle(confidence, c))}>
              {c}
            </Chip>
          ))}
          <span className="mx-1 w-px bg-border" />
          {(['critical', 'high', 'medium', 'low'] as const).map((s) => (
            <Chip key={s} on={severity.includes(s)} onClick={() => set('severity', toggle(severity, s))}>
              {s}
            </Chip>
          ))}
        </div>
      </Card>

      {vulns.isError && <Alert>Could not load vulnerabilities: {(vulns.error as Error).message}</Alert>}
      <div className="flex items-center justify-between text-sm text-muted-foreground">
        <span>{data ? `${data.total} vulnerabilit${data.total === 1 ? 'y' : 'ies'}` : 'Loading…'}</span>
        {vulns.isFetching && <RefreshCw className="size-4 animate-spin" />}
      </div>
      {data && data.items.length === 0 && (
        <EmptyState title="No matching vulnerabilities">
          {anyFilter ? 'Try other filters.' : 'Nothing matched yet — vulnerabilities are collected with the daily run (or “Run collection now”).'}
        </EmptyState>
      )}

      <div className="grid gap-2">
        {data?.items.map((v) => (
          <Card key={v.cve_id} className="p-0">
            <button type="button" onClick={() => setOpen(v.cve_id)} className="grid w-full gap-2 p-4 text-left hover:bg-accent/40">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-sm font-semibold">{v.cve_id}</span>
                <SeverityBadge severity={v.severity} score={v.cvss_score} />
                <ExploitBadges exploited={v.exploited} isKev={v.is_kev} disclosed={v.publicly_disclosed} />
                {v.has_patch ? <Badge variant="success">Patch</Badge> : <Badge variant="outline">No patch listed</Badge>}
                <span className="ml-auto text-xs text-muted-foreground">{formatDateTime(v.published_at ?? v.first_seen_at)}</span>
              </div>
              <div className="text-sm">{v.title}</div>
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                {v.matches.slice(0, 5).map((m) => (
                  <span key={m.product_id} className="inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5">
                    {m.product_name}
                    {m.matched_versions.length > 0 && <span className="text-muted-foreground">{m.matched_versions.join(', ')}</span>}
                    <ConfidenceBadge value={m.confidence} />
                  </span>
                ))}
                {v.patches
                  .filter((p) => p.kb)
                  .slice(0, 3)
                  .map((p) => (
                    <Badge key={p.kb} variant="outline">
                      {p.kb}
                    </Badge>
                  ))}
              </div>
            </button>
          </Card>
        ))}
      </div>

      {data && totalPages > 1 && (
        <nav className="flex items-center justify-center gap-2" aria-label="Pagination">
          <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setParams((p) => (p.set('page', String(page - 1)), p))}>
            Previous
          </Button>
          <span className="text-sm text-muted-foreground">
            Page {page} of {totalPages}
          </span>
          <Button variant="outline" size="sm" disabled={page >= totalPages} onClick={() => setParams((p) => (p.set('page', String(page + 1)), p))}>
            Next
          </Button>
        </nav>
      )}
      {open && <VulnDetailDialog cve={open} onClose={() => setOpen(null)} />}
    </>
  )
}
