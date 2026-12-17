import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bookmark, BookmarkPlus, Check, Trash2 } from 'lucide-react'
import { useSearchParams } from 'react-router'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/overlay'
import { ApiError, api, type SavedView, type SavedViewPage } from '@/lib/api'

/** The filter part of the URL, in a stable order, without paging. */
export function viewQuery(params: URLSearchParams): string {
  // paging and an open detail (cve / item) are not part of a view
  const entries = [...params.entries()].filter(([k]) => !['page', 'cve', 'item'].includes(k))
  entries.sort(([a], [b]) => a.localeCompare(b))
  return new URLSearchParams(entries).toString()
}

/** Named filter combinations for a list page (stored on the server, shared by everyone using the portal). */
export function SavedViews({ page }: { page: SavedViewPage }) {
  const qc = useQueryClient()
  const [params, setParams] = useSearchParams()
  const key = ['saved-views', page]
  const views = useQuery({ queryKey: key, queryFn: () => api<SavedView[]>(`/api/saved-views?page=${page}`) })
  const current = viewQuery(params)
  const active = views.data?.find((v) => viewQuery(new URLSearchParams(v.query)) === current)

  const save = useMutation({
    mutationFn: (name: string) => api<SavedView>('/api/saved-views', { json: { page, name, query: current } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key }),
    onError: (e) => window.alert(e instanceof ApiError ? e.message : 'Could not save the view.'),
  })
  const remove = useMutation({
    mutationFn: (id: number) => api(`/api/saved-views/${id}`, { method: 'DELETE' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key }),
  })

  function onSave() {
    const name = window.prompt('Name for this view (same name replaces it):', active?.name ?? '')?.trim()
    if (name) save.mutate(name.slice(0, 80))
  }

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="outline" size="sm" aria-label="Saved views">
          <Bookmark /> {active ? active.name : 'Views'}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="min-w-56">
        <DropdownMenuLabel>Saved views</DropdownMenuLabel>
        {views.data?.length === 0 && <div className="px-2 py-1.5 text-xs text-muted-foreground">None yet — set filters, then save them.</div>}
        {views.data?.map((v) => (
          <DropdownMenuItem key={v.id} onSelect={() => setParams(new URLSearchParams(v.query), { replace: true })} className="group">
            {v.id === active?.id ? <Check /> : <span className="size-4" />}
            <span className="flex-1 truncate">{v.name}</span>
            <button
              type="button"
              aria-label={`Delete view ${v.name}`}
              className="rounded p-0.5 text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
              onClick={(e) => {
                e.preventDefault()
                e.stopPropagation()
                if (window.confirm(`Delete the view “${v.name}”?`)) remove.mutate(v.id)
              }}
            >
              <Trash2 className="size-3.5" />
            </button>
          </DropdownMenuItem>
        ))}
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={onSave} disabled={!current}>
          <BookmarkPlus /> {current ? 'Save current filters…' : 'Set filters to save a view'}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
