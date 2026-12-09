import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { RefreshCw, Search, X } from 'lucide-react'
import { type FormEvent, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router'
import { EmptyState, PageHeader, RunNowButton, Select } from '@/components/common'
import { IncidentCard, KIND_LABEL } from '@/components/incident'
import { SavedViews } from '@/components/SavedViews'
import { Button } from '@/components/ui/button'
import { Alert, Card } from '@/components/ui/card'
import { Input } from '@/components/ui/form'
import { api, type IncidentFacets, type IncidentKind, type IncidentPage } from '@/lib/api'
import { cn } from '@/lib/utils'

const PAGE_SIZE = 30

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

export function IncidentsPage() {
  const [params, setParams] = useSearchParams()
  const [search, setSearch] = useState(params.get('q') ?? '')
  useEffect(() => setSearch(params.get('q') ?? ''), [params])
  const set = (key: string, value: string | string[] | null) => {
    const next = new URLSearchParams(params)
    next.delete(key)
    if (Array.isArray(value)) value.forEach((v) => next.append(key, v))
    else if (value) next.set(key, value)
    next.delete('page')
    setParams(next, { replace: true })
  }
  const kinds = params.getAll('kind')
  const page = Number(params.get('page') ?? '1')
  const query = new URLSearchParams(params)
  query.set('page_size', String(PAGE_SIZE))

  const list = useQuery({
    queryKey: ['incidents', query.toString()],
    queryFn: () => api<IncidentPage>(`/api/incidents?${query.toString()}`),
    placeholderData: keepPreviousData,
  })
  const facets = useQuery({ queryKey: ['incident-facets'], queryFn: () => api<IncidentFacets>('/api/incidents/facets'), staleTime: 60_000 })
  const data = list.data
  const totalPages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1
  const anyFilter = [...params.keys()].some((k) => k !== 'page')

  function onSearch(e: FormEvent) {
    e.preventDefault()
    set('q', search.trim() || null)
  }

  return (
    <>
      <PageHeader
        title="Cyberattacks"
        description="Recently breached and attacked organisations: verified breaches, ransomware leak-site claims and newsroom reports."
        actions={
          <>
            <SavedViews page="cyberattacks" />
            <RunNowButton />
          </>
        }
      />
      <Alert variant="info">
        Ransomware entries are <strong>claims published by criminal groups</strong> on their leak sites. They are not confirmed by the named
        organisation and can be exaggerated or false.
      </Alert>
      <Card className="grid gap-3 p-4">
        <form onSubmit={onSearch} className="flex gap-2" role="search">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input aria-label="Search cyberattacks" placeholder="Organisation, domain, group…" className="pl-8" value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
          <Button type="submit" variant="secondary">
            Search
          </Button>
        </form>
        <div className="flex flex-wrap items-center gap-2">
          <Select aria-label="Country" value={params.get('country') ?? ''} onChange={(e) => set('country', e.target.value || null)}>
            <option value="">All countries</option>
            {facets.data?.countries.map((c) => (
              <option key={c.key} value={c.key}>
                {c.key} ({c.count})
              </option>
            ))}
          </Select>
          <Select aria-label="Sector" value={params.get('sector') ?? ''} onChange={(e) => set('sector', e.target.value || null)}>
            <option value="">All sectors</option>
            {facets.data?.sectors.map((c) => (
              <option key={c.key} value={c.key}>
                {c.key} ({c.count})
              </option>
            ))}
          </Select>
          <Select aria-label="Threat group" value={params.get('actor') ?? ''} onChange={(e) => set('actor', e.target.value || null)}>
            <option value="">All groups</option>
            {facets.data?.actors.map((c) => (
              <option key={c.key} value={c.key}>
                {c.key} ({c.count})
              </option>
            ))}
          </Select>
          <label className="flex items-center gap-1.5 text-sm">
            <span className="text-muted-foreground">From</span>
            <Input type="date" className="w-auto" value={params.get('date_from') ?? ''} onChange={(e) => set('date_from', e.target.value || null)} />
          </label>
          <Button variant={params.get('dach') === 'true' ? 'default' : 'outline'} size="sm" onClick={() => set('dach', params.get('dach') === 'true' ? null : 'true')}>
            DACH only (CH · DE · AT)
          </Button>
          {anyFilter && (
            <Button variant="ghost" size="sm" onClick={() => setParams(new URLSearchParams(), { replace: true })}>
              <X /> Clear filters
            </Button>
          )}
        </div>
        <div className="flex flex-wrap gap-1.5" aria-label="Kind filter">
          {(['breach', 'ransomware', 'attack'] as IncidentKind[]).map((k) => (
            <Chip key={k} on={kinds.includes(k)} onClick={() => set('kind', kinds.includes(k) ? kinds.filter((x) => x !== k) : [...kinds, k])}>
              {KIND_LABEL[k]} {facets.data && <span className="text-muted-foreground">{facets.data.kinds.find((x) => x.key === k)?.count ?? 0}</span>}
            </Chip>
          ))}
        </div>
      </Card>

      {list.isError && <Alert>Could not load cyberattacks: {(list.error as Error).message}</Alert>}
      <div className="flex items-center justify-between text-sm text-muted-foreground">
        <span>{data ? `${data.total} entr${data.total === 1 ? 'y' : 'ies'}` : 'Loading…'}</span>
        {list.isFetching && <RefreshCw className="size-4 animate-spin" />}
      </div>
      {data && data.items.length === 0 && (
        <EmptyState title="No entries">{anyFilter ? 'Try other filters.' : 'Collected with the daily run — or start one now.'}</EmptyState>
      )}
      <ul className="grid gap-3">
        {data?.items.map((i) => (
          <li key={i.id}>
            <Card className="p-4">
              <IncidentCard i={i} />
            </Card>
          </li>
        ))}
      </ul>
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
    </>
  )
}
