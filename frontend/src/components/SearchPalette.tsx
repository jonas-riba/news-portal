import * as DialogPrimitive from '@radix-ui/react-dialog'
import { useQuery } from '@tanstack/react-query'
import { Boxes, Building2, Crosshair, ExternalLink, Newspaper, Search, ShieldAlert } from 'lucide-react'
import { type ReactNode, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router'
import { api, type SearchResults } from '@/lib/api'
import { cn } from '@/lib/utils'

export interface PageLink {
  to: string
  label: string
  icon: typeof Search
}

interface Hit {
  key: string
  group: string
  icon: ReactNode
  label: string
  sub?: string
  href: string
  external?: boolean
}

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value)
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms)
    return () => clearTimeout(t)
  }, [value, ms])
  return v
}

function hitsFrom(r: SearchResults | undefined): Hit[] {
  if (!r) return []
  const icon = (I: typeof Search) => <I className="size-4" />
  return [
    ...r.cves.map((c) => ({
      key: `cve-${c.cve_id}`,
      group: 'Vulnerabilities',
      icon: icon(ShieldAlert),
      label: `${c.cve_id} — ${c.title}`,
      sub: [c.severity, c.exploited ? 'exploited' : null, c.relevant ? 'affects your products' : 'not matched to your products']
        .filter(Boolean)
        .join(' · '),
      href: `/security?cve=${encodeURIComponent(c.cve_id)}`,
    })),
    ...r.news.map((n) => ({
      key: `news-${n.id}`,
      group: 'Microsoft News',
      icon: icon(Newspaper),
      label: n.title,
      sub: `${n.source_name}${n.published_at ? ` · ${n.published_at.slice(0, 10)}` : ''}`,
      href: n.url,
      external: true,
    })),
    ...r.tenant.map((t) => ({
      key: `tenant-${t.id}`,
      group: 'Microsoft 365 Tenant',
      icon: icon(Building2),
      label: `${t.external_id} — ${t.title}`,
      sub: t.kind === 'issue' ? (t.is_resolved ? 'Service health · resolved' : 'Service health · active') : 'Message center',
      href: `/tenant?${t.kind === 'message' ? 'kind=message&' : ''}item=${t.id}`,
    })),
    ...r.incidents.map((i) => ({
      key: `inc-${i.id}`,
      group: 'Cyberattacks',
      icon: icon(Crosshair),
      label: i.organisation ? `${i.organisation} — ${i.title}` : i.title,
      sub: [i.country, i.kind, i.disclosed_at.slice(0, 10)].filter(Boolean).join(' · '),
      href: i.url,
      external: true,
    })),
    ...r.products.map((p) => ({
      key: `prod-${p.id}`,
      group: 'Monitored Products',
      icon: icon(Boxes),
      label: p.name,
      sub: p.enabled ? 'Show its vulnerabilities' : 'disabled',
      href: `/security?product_id=${p.id}`,
    })),
  ]
}

/** Ctrl+K / ⌘K / "/" search over everything, plus quick navigation to pages. */
export function SearchPalette({ open, onOpenChange, pages }: { open: boolean; onOpenChange: (v: boolean) => void; pages: readonly PageLink[] }) {
  const navigate = useNavigate()
  const [q, setQ] = useState('')
  const [active, setActive] = useState(0)
  const term = useDebounced(q.trim(), 220)
  const results = useQuery({
    queryKey: ['search', term],
    queryFn: () => api<SearchResults>(`/api/search?q=${encodeURIComponent(term)}`),
    enabled: open && term.length >= 2,
    staleTime: 30_000,
  })

  const hits = useMemo(() => {
    const lower = q.trim().toLowerCase()
    const pageHits: Hit[] = pages
      .filter((p) => !lower || p.label.toLowerCase().includes(lower))
      .slice(0, lower ? 4 : 12)
      .map((p) => ({ key: `page-${p.to}`, group: 'Go to', icon: <p.icon className="size-4" />, label: p.label, href: p.to }))
    // A query that names a page ("patch", "trends") most likely means "go there": pages first then.
    const dataHits = term.length >= 2 ? hitsFrom(results.data) : []
    return lower ? [...pageHits, ...dataHits] : [...dataHits, ...pageHits]
  }, [q, term, pages, results.data])

  useEffect(() => setActive(0), [term, q])
  useEffect(() => {
    if (!open) setQ('')
  }, [open])

  function go(h: Hit | undefined) {
    if (!h) return
    onOpenChange(false)
    if (h.external) window.open(h.href, '_blank', 'noopener,noreferrer')
    else navigate(h.href)
  }

  function onKey(e: React.KeyboardEvent) {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActive((a) => Math.min(hits.length - 1, a + 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActive((a) => Math.max(0, a - 1))
    } else if (e.key === 'Enter') {
      e.preventDefault()
      go(hits[active])
    }
  }

  let lastGroup = ''
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/45" />
        <DialogPrimitive.Content
          className="fixed top-[12vh] left-1/2 z-50 flex max-h-[70vh] w-[calc(100%-2rem)] max-w-2xl -translate-x-1/2 flex-col overflow-hidden rounded-lg border bg-card shadow-xl"
          aria-describedby={undefined}
        >
          <DialogPrimitive.Title className="sr-only">Search</DialogPrimitive.Title>
          <div className="flex items-center gap-2 border-b px-4">
            <Search className="size-4 text-muted-foreground" aria-hidden />
            <input
              autoFocus
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={onKey}
              placeholder="Search CVE, KB number, news, organisation, tenant post, product — or a page…"
              aria-label="Search"
              role="combobox"
              aria-expanded
              aria-controls="search-results"
              aria-activedescendant={hits[active] ? `hit-${active}` : undefined}
              className="h-12 flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground"
            />
            <kbd className="hidden rounded border px-1.5 text-[10px] text-muted-foreground sm:block">Esc</kbd>
          </div>
          <ul id="search-results" role="listbox" aria-label="Results" className="overflow-y-auto p-2">
            {term.length >= 2 && results.isFetching && !results.data && <li className="px-3 py-2 text-sm text-muted-foreground">Searching…</li>}
            {term.length >= 2 && results.data && hits.every((h) => h.group === 'Go to') && (
              <li className="px-3 py-2 text-sm text-muted-foreground">Nothing found for “{term}”.</li>
            )}
            {hits.map((h, idx) => {
              const header = h.group !== lastGroup ? h.group : null
              lastGroup = h.group
              return (
                <li key={h.key} role="presentation">
                  {header && <div className="px-3 pt-2 pb-1 text-[11px] font-medium tracking-wide text-muted-foreground uppercase">{header}</div>}
                  <div
                    id={`hit-${idx}`}
                    role="option"
                    aria-selected={idx === active}
                    onMouseMove={() => setActive(idx)}
                    onClick={() => go(h)}
                    className={cn('flex cursor-pointer items-start gap-3 rounded-md px-3 py-2', idx === active && 'bg-accent')}
                  >
                    <span className="mt-0.5 text-muted-foreground">{h.icon}</span>
                    <span className="grid min-w-0 flex-1">
                      <span className="truncate text-sm">{h.label}</span>
                      {h.sub && <span className="truncate text-xs text-muted-foreground">{h.sub}</span>}
                    </span>
                    {h.external && <ExternalLink className="mt-1 size-3.5 text-muted-foreground" aria-label="opens the source" />}
                  </div>
                </li>
              )
            })}
          </ul>
          <div className="border-t px-4 py-2 text-[11px] text-muted-foreground">↑ ↓ to move · Enter to open · Ctrl+K or / anywhere to search</div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}
