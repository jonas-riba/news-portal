import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { type FormEvent, useState } from 'react'
import { useSearchParams } from 'react-router'
import { CATEGORY_LABELS, PageHeader, RunNowButton, Select, Switch } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/form'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/overlay'
import { ApiError, api, isAdmin, type Source, type SourceHealth } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { formatDateTime, relativeTime, safeHref } from '@/lib/utils'

const KIND_LABEL: Record<Source['kind'], string> = {
  rss: 'RSS / Atom',
  learn_whatsnew: "Learn “What's new” page",
  hibp: 'Have I Been Pwned API',
  ransomware_live: 'ransomware.live API',
}
const SECTION_LABEL: Record<Source['section'], string> = { news: 'Microsoft News', incidents: 'Cyberattacks' }

interface FormState {
  key: string
  name: string
  kind: Source['kind']
  section: Source['section']
  url: string
  categories: string[]
  maxAge: string
  skipPrefixes: string
  onlyMatching: boolean
}

const EMPTY: FormState = { key: '', name: '', kind: 'rss', section: 'news', url: '', categories: [], maxAge: '365', skipPrefixes: '', onlyMatching: false }

function toForm(s: Source): FormState {
  return {
    key: s.key,
    name: s.name,
    kind: s.kind,
    section: s.section,
    url: s.url,
    categories: s.default_categories,
    maxAge: s.fetch_config.max_age_days ? String(s.fetch_config.max_age_days) : '',
    skipPrefixes: ((s.fetch_config.skip_tag_prefixes as string[] | undefined) ?? []).join(', '),
    onlyMatching: s.fetch_config.only_matching === true,
  }
}

function SourceDialog({ source, open, onOpenChange }: { source: Source | null; open: boolean; onOpenChange: (o: boolean) => void }) {
  const qc = useQueryClient()
  const [form, setForm] = useState<FormState>(source ? toForm(source) : EMPTY)
  const [error, setError] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: () => {
      const fetch_config: Record<string, unknown> = { ...(source?.fetch_config ?? {}) }
      if (form.maxAge) fetch_config.max_age_days = Number(form.maxAge)
      else delete fetch_config.max_age_days
      const prefixes = form.skipPrefixes.split(',').map((p) => p.trim()).filter(Boolean)
      if (prefixes.length) fetch_config.skip_tag_prefixes = prefixes
      else delete fetch_config.skip_tag_prefixes
      if (form.onlyMatching) fetch_config.only_matching = true
      else delete fetch_config.only_matching
      const body = { name: form.name, url: form.url, default_categories: form.categories, fetch_config }
      return source
        ? api<Source>(`/api/sources/${source.id}`, { method: 'PATCH', json: body })
        : api<Source>('/api/sources', { json: { ...body, key: form.key, kind: form.kind, section: form.section } })
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['sources'] })
      onOpenChange(false)
    },
    onError: (e) => setError(e instanceof ApiError ? e.message : 'Could not save the source.'),
  })
  const f = (k: keyof FormState) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value })

  function onSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    save.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <div className="grid gap-1">
          <DialogTitle>{source ? `Edit ${source.name}` : 'Add source'}</DialogTitle>
          <DialogDescription>Changes apply from the next collection run.</DialogDescription>
        </div>
        <form onSubmit={onSubmit} className="grid gap-4">
          {error && <Alert>{error}</Alert>}
          {!source && (
            <div className="grid grid-cols-2 gap-3">
              <div className="grid gap-2">
                <Label htmlFor="src-key">Key</Label>
                <Input id="src-key" placeholder="windows-health" value={form.key} onChange={f('key')} required />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="src-kind">Type</Label>
                <Select id="src-kind" value={form.kind} onChange={f('kind')}>
                  <option value="rss">{KIND_LABEL.rss}</option>
                  {form.section === 'news' && <option value="learn_whatsnew">{KIND_LABEL.learn_whatsnew}</option>}
                </Select>
              </div>
              <div className="col-span-2 grid gap-2">
                <Label htmlFor="src-section">Feeds into</Label>
                <Select id="src-section" value={form.section} onChange={(e) => setForm({ ...form, section: e.target.value as Source['section'], kind: 'rss' })}>
                  <option value="news">{SECTION_LABEL.news}</option>
                  <option value="incidents">{SECTION_LABEL.incidents} (only incident articles are kept)</option>
                </Select>
              </div>
            </div>
          )}
          <div className="grid gap-2">
            <Label htmlFor="src-name">Name</Label>
            <Input id="src-name" value={form.name} onChange={f('name')} required />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="src-url">URL (https)</Label>
            <Input id="src-url" type="url" value={form.url} onChange={f('url')} required />
          </div>
          <fieldset className="grid gap-2">
            <legend className="mb-2 text-sm font-medium">Default categories (applied to every item)</legend>
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(CATEGORY_LABELS)
                .filter(([k]) => k !== 'uncategorised')
                .map(([k, label]) => {
                  const on = form.categories.includes(k)
                  return (
                    <button
                      key={k}
                      type="button"
                      aria-pressed={on}
                      onClick={() => setForm({ ...form, categories: on ? form.categories.filter((c) => c !== k) : [...form.categories, k] })}
                      className={`rounded-full border px-2.5 py-0.5 text-xs ${on ? 'border-primary bg-primary/12 text-primary' : 'hover:bg-accent'}`}
                    >
                      {label}
                    </button>
                  )
                })}
            </div>
          </fieldset>
          <div className="grid grid-cols-2 gap-3">
            <div className="grid gap-2">
              <Label htmlFor="src-age">Ignore items older than (days)</Label>
              <Input id="src-age" type="number" min={1} value={form.maxAge} onChange={f('maxAge')} />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="src-skip">Skip product tags starting with</Label>
              <Input id="src-skip" placeholder="Dynamics 365, Power Apps" value={form.skipPrefixes} onChange={f('skipPrefixes')} />
            </div>
          </div>
          {form.section === 'news' && (
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                className="mt-0.5 size-4 accent-primary"
                checked={form.onlyMatching}
                onChange={(e) => setForm({ ...form, onlyMatching: e.target.checked })}
              />
              <span>
                Only keep Microsoft topics that match a category
                <span className="block text-xs text-muted-foreground">For general tech or security sites (heise, WIRED, …): everything else in the feed is ignored.</span>
              </span>
            </label>
          )}
          <Button type="submit" disabled={save.isPending}>
            {save.isPending ? 'Saving…' : 'Save'}
          </Button>
        </form>
      </DialogContent>
    </Dialog>
  )
}

const PROBLEM: (SourceHealth['state'] | undefined)[] = ['broken', 'quiet']
const BROKEN_DAYS = 3
const QUIET_DAYS = 60

/** State of a source in words; broken and quiet say for how long. */
function HealthBadge({ health }: { health: SourceHealth }) {
  switch (health?.state) {
    case 'ok':
      return <Badge variant="success">ok</Badge>
    case 'failing':
      return <Badge variant="destructive">error</Badge>
    case 'broken':
      return <Badge variant="destructive">broken · failing for {health.days} days</Badge>
    case 'quiet':
      return <Badge variant="warning">quiet · nothing new for {health.days} days</Badge>
    case 'disabled':
      return <Badge variant="outline">disabled</Badge>
    default:
      return <Badge variant="outline">not collected yet</Badge>
  }
}

export function SourcesPage() {
  const admin = isAdmin(useAuth().user)
  const qc = useQueryClient()
  const sources = useQuery({ queryKey: ['sources'], queryFn: () => api<Source[]>('/api/sources') })
  const [editing, setEditing] = useState<Source | null | 'new'>(null)
  const patch = useMutation({
    mutationFn: ({ id, body }: { id: number; body: Partial<Source> }) => api<Source>(`/api/sources/${id}`, { method: 'PATCH', json: body }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['sources'] }),
  })
  const remove = useMutation({
    mutationFn: (id: number) => api(`/api/sources/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['sources'] })
      void qc.invalidateQueries({ queryKey: ['news'] })
    },
  })

  const [params, setParams] = useSearchParams()
  const onlyProblems = params.get('health') === 'problem'
  const problems = sources.data?.filter((s) => PROBLEM.includes(s.health?.state)) ?? []
  // broken and quiet sources first, so they are not buried in the alphabetical list
  const shown = onlyProblems ? problems : sources.data && [...problems, ...sources.data.filter((s) => !problems.includes(s))]
  return (
    <>
      <PageHeader
        title="Sources"
        description="The registry of feeds and pages the worker collects from."
        actions={
          <>
            {admin && (
              <Button variant="outline" size="sm" onClick={() => setEditing('new')}>
                <Plus /> Add source
              </Button>
            )}
            <RunNowButton />
          </>
        }
      />
      {sources.isError && <Alert>Could not load sources: {(sources.error as Error).message}</Alert>}
      {(problems.length > 0 || onlyProblems) && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <Button size="sm" variant={onlyProblems ? 'default' : 'outline'} aria-pressed={onlyProblems} onClick={() => setParams(onlyProblems ? {} : { health: 'problem' }, { replace: true })}>
            Needs action ({problems.length})
          </Button>
          <span className="text-muted-foreground">Broken: failing for {BROKEN_DAYS}+ days · Quiet: nothing new for {QUIET_DAYS}+ days</span>
        </div>
      )}
      {onlyProblems && problems.length === 0 && <p className="text-sm text-muted-foreground">All sources are fine.</p>}
      <div className="grid gap-3">
        {shown?.map((s) => (
          <Card key={s.id} className="grid gap-2 p-4">
            <div className="flex flex-wrap items-start gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{s.name}</span>
                  <Badge variant="outline">{KIND_LABEL[s.kind]}</Badge>
                  <Badge variant="outline">{SECTION_LABEL[s.section]}</Badge>
                  {s.fetch_config.only_matching === true && <Badge variant="outline">Microsoft topics only</Badge>}
                  <HealthBadge health={s.health} />
                </div>
                <a href={safeHref(s.url)} target="_blank" rel="noreferrer noopener" className="block truncate text-xs text-muted-foreground hover:underline">
                  {s.url}
                </a>
              </div>
              {admin && <div className="flex items-center gap-2">
                <Switch label={`Enable ${s.name}`} checked={s.enabled} onChange={(v) => patch.mutate({ id: s.id, body: { enabled: v } })} />
                <Button variant="ghost" size="icon" aria-label={`Edit ${s.name}`} onClick={() => setEditing(s)}>
                  <Pencil />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label={`Delete ${s.name}`}
                  onClick={() => {
                    if (window.confirm(`Delete “${s.name}” and its ${s.article_count} articles? This cannot be undone.`)) remove.mutate(s.id)
                  }}
                >
                  <Trash2 />
                </Button>
              </div>}
            </div>
            <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted-foreground">
              {s.section === 'news' && <span>{s.article_count} articles</span>}
              <span>Last success: {s.last_success_at ? `${relativeTime(s.last_success_at)}` : '—'}</span>
              {s.last_item_count != null && <span>Last fetch: {s.last_item_count} items</span>}
              <span>Categories: {s.default_categories.map((c) => CATEGORY_LABELS[c] ?? c).join(', ') || 'from content'}</span>
            </div>
            {s.last_error && (
              <Alert>
                {s.last_error} <span className="text-xs opacity-80">({formatDateTime(s.last_error_at)})</span>
              </Alert>
            )}
            {PROBLEM.includes(s.health?.state) && s.health.advice && (
              <div className="flex flex-wrap items-center gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm">
                <span className="min-w-0 flex-1">{s.health.advice}</span>
                {admin && (
                  <>
                    <Button size="sm" variant="outline" onClick={() => setEditing(s)}>
                      Change URL
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => patch.mutate({ id: s.id, body: { enabled: false } })}>
                      Disable
                    </Button>
                  </>
                )}
              </div>
            )}
          </Card>
        ))}
      </div>
      {editing && (
        <SourceDialog
          key={editing === 'new' ? 'new' : editing.id}
          source={editing === 'new' ? null : editing}
          open
          onOpenChange={(o) => !o && setEditing(null)}
        />
      )}
    </>
  )
}
