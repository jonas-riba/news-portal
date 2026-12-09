import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bookmark, BookmarkCheck, CheckCheck, ExternalLink, Eye, EyeOff, RefreshCw, Search, Sparkles, X } from 'lucide-react'
import { type FormEvent, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router'
import { CATEGORY_LABELS, CategoryBadges, EmptyState, ImportanceBadge, PageHeader, Select } from '@/components/common'
import { SavedViews } from '@/components/SavedViews'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card } from '@/components/ui/card'
import { Input } from '@/components/ui/form'
import { type Article, api, type Facets, type NewsPage as NewsPageData } from '@/lib/api'
import { cn, formatDateTime, safeHref } from '@/lib/utils'

const PAGE_SIZE = 25

/** Filters live in the URL so a filtered view can be bookmarked and survives a reload. */
function useFilters() {
  const [params, setParams] = useSearchParams()
  const set = (key: string, value: string | string[] | null) => {
    const next = new URLSearchParams(params)
    next.delete(key)
    if (Array.isArray(value)) value.forEach((v) => next.append(key, v))
    else if (value) next.set(key, value)
    next.delete('page')
    setParams(next, { replace: true })
  }
  return { params, set, setParams }
}

function toggle(list: string[], value: string) {
  return list.includes(value) ? list.filter((v) => v !== value) : [...list, value]
}

export function NewsPage() {
  const qc = useQueryClient()
  const { params, set, setParams } = useFilters()
  const page = Number(params.get('page') ?? '1')
  const category = params.getAll('category')
  const importance = params.getAll('importance')
  const [search, setSearch] = useState(params.get('q') ?? '')
  useEffect(() => setSearch(params.get('q') ?? ''), [params])

  const query = new URLSearchParams(params)
  query.set('page_size', String(PAGE_SIZE))
  const newsKey = ['news', query.toString()]
  const news = useQuery({
    queryKey: newsKey,
    queryFn: () => api<NewsPageData>(`/api/news?${query.toString()}`),
    placeholderData: keepPreviousData,
  })
  const facets = useQuery({ queryKey: ['news-facets'], queryFn: () => api<Facets>('/api/news/facets'), staleTime: 60_000 })

  const updateArticle = (updated: Article) => {
    qc.setQueryData<NewsPageData>(newsKey, (old) => old && { ...old, items: old.items.map((a) => (a.id === updated.id ? updated : a)) })
    void qc.invalidateQueries({ queryKey: ['dashboard'] })
  }
  const setState = useMutation({
    mutationFn: ({ id, body }: { id: number; body: { is_read?: boolean; is_bookmarked?: boolean } }) =>
      api<Article>(`/api/news/${id}/state`, { json: body }),
    onSuccess: updateArticle,
  })
  const markAll = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = {
        category,
        importance,
        source: params.getAll('source'),
        q: params.get('q') || null,
        date_from: params.get('date_from') || null,
        date_to: params.get('date_to') || null,
        bookmarked: params.get('bookmarked') === 'true',
        status: 'unread',
        min_relevance: Number(params.get('min_relevance') ?? 0),
      }
      return api<{ marked: number }>('/api/news/mark-read', { json: body })
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['news'] })
      void qc.invalidateQueries({ queryKey: ['dashboard'] })
    },
  })

  function onSearch(e: FormEvent) {
    e.preventDefault()
    set('q', search.trim() || null)
  }

  const data = news.data
  const totalPages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1
  const anyFilter = [...params.keys()].some((k) => k !== 'page')

  return (
    <>
      <PageHeader
        title="Microsoft News"
        description="Collected from the source registry, categorised and deduplicated."
        actions={
          <>
            <SavedViews page="news" />
            <Button variant="outline" size="sm" onClick={() => markAll.mutate()} disabled={markAll.isPending || !data?.total}>
              <CheckCheck /> Mark all shown as read
            </Button>
          </>
        }
      />

      <Card className="grid gap-3 p-4">
        <form onSubmit={onSearch} className="flex gap-2" role="search">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input aria-label="Search news" placeholder="Search titles and content…" className="pl-8" value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
          <Button type="submit" variant="secondary">
            Search
          </Button>
        </form>
        <div className="flex flex-wrap items-center gap-2">
          <Select aria-label="Read status" value={params.get('status') ?? 'all'} onChange={(e) => set('status', e.target.value === 'all' ? null : e.target.value)}>
            <option value="all">All</option>
            <option value="unread">Unread</option>
            <option value="read">Read</option>
          </Select>
          <Select aria-label="Source" value={params.get('source') ?? ''} onChange={(e) => set('source', e.target.value || null)}>
            <option value="">All sources</option>
            {facets.data?.sources.map((s) => (
              <option key={s.key} value={s.key}>
                {s.label} ({s.count})
              </option>
            ))}
          </Select>
          <Select aria-label="Sort" value={params.get('sort') ?? 'newest'} onChange={(e) => set('sort', e.target.value === 'newest' ? null : e.target.value)}>
            <option value="newest">Newest first</option>
            <option value="relevance">Most relevant first</option>
          </Select>
          <label className="flex items-center gap-1.5 text-sm">
            <span className="text-muted-foreground">From</span>
            <Input type="date" className="w-auto" value={params.get('date_from') ?? ''} onChange={(e) => set('date_from', e.target.value || null)} />
          </label>
          <label className="flex items-center gap-1.5 text-sm">
            <span className="text-muted-foreground">To</span>
            <Input type="date" className="w-auto" value={params.get('date_to') ?? ''} onChange={(e) => set('date_to', e.target.value || null)} />
          </label>
          <Button
            variant={params.get('bookmarked') === 'true' ? 'default' : 'outline'}
            size="sm"
            onClick={() => set('bookmarked', params.get('bookmarked') === 'true' ? null : 'true')}
          >
            <Bookmark /> Bookmarks
          </Button>
          {anyFilter && (
            <Button variant="ghost" size="sm" onClick={() => setParams(new URLSearchParams(), { replace: true })}>
              <X /> Clear filters
            </Button>
          )}
        </div>
        <div className="flex flex-wrap gap-1.5" aria-label="Importance filter">
          {(['critical', 'high', 'normal', 'low'] as const).map((imp) => (
            <button
              key={imp}
              type="button"
              aria-pressed={importance.includes(imp)}
              onClick={() => set('importance', toggle(importance, imp))}
              className={cn('rounded-full border px-2.5 py-0.5 text-xs capitalize transition-colors', importance.includes(imp) ? 'border-primary bg-primary/12 text-primary' : 'hover:bg-accent')}
            >
              {imp}
            </button>
          ))}
          <span className="mx-1 w-px bg-border" />
          {facets.data?.categories
            .filter((c) => c.count > 0)
            .map((c) => (
              <button
                key={c.key}
                type="button"
                aria-pressed={category.includes(c.key)}
                onClick={() => set('category', toggle(category, c.key))}
                className={cn('rounded-full border px-2.5 py-0.5 text-xs transition-colors', category.includes(c.key) ? 'border-primary bg-primary/12 text-primary' : 'hover:bg-accent')}
              >
                {CATEGORY_LABELS[c.key] ?? c.label} <span className="text-muted-foreground">{c.count}</span>
              </button>
            ))}
        </div>
      </Card>

      {news.isError && <Alert>Could not load news: {(news.error as Error).message}</Alert>}
      <div className="flex items-center justify-between text-sm text-muted-foreground">
        <span>{data ? `${data.total} article${data.total === 1 ? '' : 's'}` : 'Loading…'}</span>
        {news.isFetching && <RefreshCw className="size-4 animate-spin" />}
      </div>

      {data && data.items.length === 0 && (
        <EmptyState title="No articles match">
          {anyFilter ? 'Try removing some filters.' : 'Nothing collected yet — run a collection from the dashboard or wait for the daily run at 06:00.'}
        </EmptyState>
      )}

      <ul className="grid gap-3">
        {data?.items.map((a) => (
          <li key={a.id}>
            <Card className={cn('grid gap-2 p-4', a.is_read && 'opacity-70')}>
              <div className="flex items-start gap-3">
                <div className="min-w-0 flex-1">
                  <a
                    href={safeHref(a.url)}
                    target="_blank"
                    rel="noreferrer noopener"
                    onClick={() => !a.is_read && setState.mutate({ id: a.id, body: { is_read: true } })}
                    className={cn('text-base leading-snug hover:text-primary hover:underline', !a.is_read && 'font-semibold')}
                  >
                    {a.title}
                    <ExternalLink className="ml-1 inline size-3.5 align-baseline opacity-60" />
                  </a>
                  <div className="mt-1 text-xs text-muted-foreground">
                    {a.source_name} · {formatDateTime(a.published_at ?? a.collected_at)}
                    {a.content_changed_at && <span> · updated {formatDateTime(a.content_changed_at)}</span>}
                    {a.also_seen_in.length > 0 && <span> · also in {a.also_seen_in.map((s) => s.source).join(', ')}</span>}
                  </div>
                </div>
                <div className="flex shrink-0 gap-1">
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={a.is_read ? 'Mark as unread' : 'Mark as read'}
                    title={a.is_read ? 'Mark as unread' : 'Mark as read'}
                    onClick={() => setState.mutate({ id: a.id, body: { is_read: !a.is_read } })}
                  >
                    {a.is_read ? <EyeOff /> : <Eye />}
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={a.is_bookmarked ? 'Remove bookmark' : 'Bookmark'}
                    title={a.is_bookmarked ? 'Remove bookmark' : 'Bookmark'}
                    onClick={() => setState.mutate({ id: a.id, body: { is_bookmarked: !a.is_bookmarked } })}
                  >
                    {a.is_bookmarked ? <BookmarkCheck className="text-primary" /> : <Bookmark />}
                  </Button>
                </div>
              </div>
              {a.ai_summary ? (
                <p className="text-sm text-muted-foreground">
                  <span
                    className="mr-1.5 inline-flex items-center gap-1 rounded border px-1 py-px align-[1px] text-[10px] font-medium uppercase tracking-wide"
                    title="Written by Claude (Anthropic) from the article text — check the original for details"
                  >
                    <Sparkles className="size-3" /> AI summary
                  </span>
                  {a.ai_summary}
                </p>
              ) : (
                a.summary && <p className="text-sm text-muted-foreground">{a.summary}</p>
              )}
              <div className="flex flex-wrap items-center gap-1.5">
                <ImportanceBadge value={a.importance} />
                <CategoryBadges categories={a.categories} />
                <Badge variant="outline" title="Relevance score for an M365 / endpoint administrator">
                  relevance {a.relevance_score}
                </Badge>
                {a.categorisation_confidence < 0.7 && (
                  <Badge variant="outline" title="Categories were inferred from the text only">
                    category uncertain
                  </Badge>
                )}
              </div>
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
