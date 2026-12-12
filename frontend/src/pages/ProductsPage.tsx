import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Cloud, MonitorSmartphone, Pencil, Plus, Trash2 } from 'lucide-react'
import { type FormEvent, useState } from 'react'
import { Link } from 'react-router'
import { useAttention } from '@/components/Attention'
import { PageHeader, Switch } from '@/components/common'
import { ConfidenceBadge } from '@/components/vuln'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/form'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/overlay'
import { ApiError, api, type Confidence, isAdmin, type Product, type VersionHint, type VersionHints } from '@/lib/api'

import { useAuth } from '@/lib/auth'
import { formatDateTime } from '@/lib/utils'

const lines = (s: string) =>
  s
    .split(/\n|,/)
    .map((x) => x.trim())
    .filter(Boolean)

interface Form {
  name: string
  vendor: string
  aliases: string
  cpe: string
  msrc: string
  versions: string
  cloud: boolean
  notes: string
  intune: boolean
  intunePatterns: string
  keptCurrent: boolean
  windowDays: string
}

const toForm = (p: Product | null): Form => ({
  name: p?.name ?? '',
  vendor: p?.vendor ?? '',
  aliases: p?.aliases.join('\n') ?? '',
  cpe: p?.cpe_patterns.join('\n') ?? '',
  msrc: p?.msrc_product_patterns.join('\n') ?? '',
  versions: p?.deployed_versions.join('\n') ?? '',
  cloud: p?.is_cloud_service ?? false,
  notes: p?.notes ?? '',
  intune: p?.version_source === 'intune',
  intunePatterns: p?.intune_patterns.join('\n') ?? '',
  keptCurrent: p?.update_window_days != null,
  windowDays: String(p?.update_window_days ?? DEFAULT_WINDOW),
})

function Area({ id, label, help, value, onChange }: { id: string; label: string; help: string; value: string; onChange: (v: string) => void }) {
  return (
    <div className="grid gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <textarea
        id={id}
        rows={3}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="rounded-md border border-input bg-card px-3 py-2 font-mono text-xs outline-none focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/30"
      />
      <p className="text-xs text-muted-foreground">{help}</p>
    </div>
  )
}

/** Replace versions of the same release line (all parts but the last) with `version`. */
export function withVersion(current: string, version: string): string {
  const lineOf = (v: string) => v.split('.').slice(0, -1).join('.')
  const kept = lines(current).filter((v) => lineOf(v) !== lineOf(version) || v.split('.').length !== version.split('.').length)
  return [...kept, version].join('\n')
}

function HintList({ title, hints, onUse }: { title: string; hints: VersionHint[]; onUse: (v: string) => void }) {
  if (!hints.length) return null
  return (
    <div className="grid gap-1">
      <div className="text-xs font-medium">{title}</div>
      <ul className="grid gap-1">
        {hints.map((h) => (
          <li key={h.line} className="flex flex-wrap items-center gap-2 rounded-md border px-2 py-1 text-xs">
            <span className="font-mono">{h.latest_fixed}</span>
            {h.kb_articles?.map((kb) => (
              <Badge key={kb} variant="outline">
                {kb}
              </Badge>
            ))}
            <span className="min-w-0 flex-1 truncate text-muted-foreground">
              {h.products?.join(', ') ?? `${h.cves} CVE range${h.cves === 1 ? '' : 's'}, e.g. ${h.example_cve}`}
              {h.release && ` · ${h.release}`}
            </span>
            <Button type="button" size="sm" variant="outline" onClick={() => onUse(h.latest_fixed)}>
              Use
            </Button>
          </li>
        ))}
      </ul>
    </div>
  )
}

function VersionSuggestions({ productId, onUse }: { productId: number; onUse: (v: string) => void }) {
  const q = useQuery({ queryKey: ['version-hints', productId], queryFn: () => api<VersionHints>(`/api/products/${productId}/version-hints`) })
  if (!q.data || (!q.data.msrc.length && !q.data.nvd.length)) return null
  return (
    <details className="rounded-md border bg-muted/30 p-2.5" open>
      <summary className="cursor-pointer text-sm font-medium">Suggested versions (latest fixed builds known to MSRC / NVD)</summary>
      <p className="mt-1 text-xs text-muted-foreground">
        If your devices are fully patched, they run at least these builds. “Use” replaces the version of the same release line. Matching then rules
        out every CVE fixed at or below that build — and confirms the ones above it.
      </p>
      <div className="mt-2 grid gap-2">
        <HintList title="Microsoft (MSRC fixed builds)" hints={q.data.msrc} onUse={onUse} />
        <HintList title="NVD (“fixed in” versions)" hints={q.data.nvd} onUse={onUse} />
      </div>
    </details>
  )
}

function ProductDialog({ product, onClose }: { product: Product | null; onClose: () => void }) {
  const qc = useQueryClient()
  const [f, setF] = useState<Form>(toForm(product))
  const [error, setError] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: () => {
      const body = {
        name: f.name.trim(),
        vendor: f.vendor.trim(),
        aliases: lines(f.aliases),
        cpe_patterns: lines(f.cpe),
        msrc_product_patterns: lines(f.msrc),
        deployed_versions: lines(f.versions),
        is_cloud_service: f.cloud,
        notes: f.notes,
        version_source: f.intune ? 'intune' : 'manual',
        intune_patterns: lines(f.intunePatterns),
        update_window_days: f.keptCurrent ? Math.min(365, Math.max(1, Number(f.windowDays) || DEFAULT_WINDOW)) : null,
      }
      return product ? api<Product>(`/api/products/${product.id}`, { method: 'PATCH', json: body }) : api<Product>('/api/products', { json: body })
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['products'] })
      void qc.invalidateQueries({ queryKey: ['vulnerabilities'] })
      void qc.invalidateQueries({ queryKey: ['dashboard'] })
      onClose()
    },
    onError: (e) => setError(e instanceof ApiError ? e.message : 'Could not save the product.'),
  })
  const set = (k: keyof Form) => (v: string) => setF({ ...f, [k]: v })
  const tenantOn = useAttention().data?.tenant_configured ?? false

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[90dvh] max-w-2xl overflow-y-auto">
        <div className="grid gap-1">
          <DialogTitle>{product ? `Edit ${product.name}` : 'Add product'}</DialogTitle>
          <DialogDescription>Matches are recalculated immediately after saving.</DialogDescription>
        </div>
        <form
          className="grid gap-4"
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            setError(null)
            save.mutate()
          }}
        >
          {error && <Alert>{error}</Alert>}
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="p-name">Name</Label>
              <Input id="p-name" value={f.name} onChange={(e) => set('name')(e.target.value)} required />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="p-vendor">Vendor</Label>
              <Input id="p-vendor" value={f.vendor} onChange={(e) => set('vendor')(e.target.value)} />
            </div>
          </div>
          {(tenantOn || f.intune) && (
          <label className="flex items-start gap-2 text-sm">
            <Switch label="Take deployed versions from Intune" checked={f.intune} onChange={(v) => setF({ ...f, intune: v })} />
            <span>
              Take deployed versions from Intune
              <span className="block text-xs text-muted-foreground">
                Filled by the collection runs when the Microsoft 365 tenant connection is configured (Settings). Manual entries below are then replaced.
              </span>
            </span>
          </label>
          )}
          {f.intune && (
            <Area id="p-intune" label="Intune patterns" value={f.intunePatterns} onChange={set('intunePatterns')}
              help="One per line. os:Windows reads OS builds of managed devices (limited to this product's release lines); anything else is an app name pattern from Intune's discovered apps, e.g. Google Chrome or 7-Zip*." />
          )}
          <Area id="p-versions" label={f.intune ? 'Deployed versions / builds (from Intune)' : 'Deployed versions / builds'} value={f.versions} onChange={set('versions')}
            help="One per line, e.g. 10.0.26100.4652 or 131.0.6778.86. With versions, matches can be confirmed — or ruled out when you are patched." />
          <div className="grid gap-2 rounded-md border p-3">
            <label className="flex items-start gap-2 text-sm">
              <Switch label="Kept current" checked={f.keptCurrent} onChange={(v) => setF({ ...f, keptCurrent: v })} />
              <span>
                Kept current (auto-update or regular patching)
                <span className="block text-xs text-muted-foreground">
                  Without versions: vulnerabilities whose update is older than the window count as installed and no longer match. Newer
                  ones stay <em>potential</em> until the window has passed. Entered versions take precedence.
                </span>
              </span>
            </label>
            {f.keptCurrent && (
              <div className="flex items-center gap-2 pl-11 text-sm">
                <Label htmlFor="p-window">Updates installed within</Label>
                <Input id="p-window" type="number" min={1} max={365} className="w-20" value={f.windowDays} onChange={(e) => set('windowDays')(e.target.value)} />
                <span>days</span>
              </div>
            )}
          </div>
          {product && !f.intune && <VersionSuggestions productId={product.id} onUse={(v) => setF((cur) => ({ ...cur, versions: withVersion(cur.versions, v) }))} />}
          <Area id="p-cpe" label="CPE identifiers (NVD)" value={f.cpe} onChange={set('cpe')}
            help="cpe:2.3:<a|o>:<vendor>:<product>, one per line. Exact names are queried at NVD; a trailing * only widens matching." />
          <Area id="p-msrc" label="MSRC product name patterns" value={f.msrc} onChange={set('msrc')}
            help="Wildcard patterns for Microsoft Update Guide product names, e.g. Windows 11 Version*. Needed for cloud services." />
          <Area id="p-aliases" label="Aliases" value={f.aliases} onChange={set('aliases')}
            help="Names used for text matching (unconfirmed matches only), at least 4 characters." />
          <label className="flex items-center gap-2 text-sm">
            <Switch label="Microsoft cloud service" checked={f.cloud} onChange={(v) => setF({ ...f, cloud: v })} />
            Microsoft-operated cloud service (an MSRC listing counts as a confirmed match)
          </label>
          <div className="grid gap-1.5">
            <Label htmlFor="p-notes">Notes</Label>
            <Input id="p-notes" value={f.notes} onChange={(e) => set('notes')(e.target.value)} />
          </div>
          <Button type="submit" disabled={save.isPending}>
            {save.isPending ? 'Saving and matching…' : 'Save'}
          </Button>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** Products without deployed versions keep every match "potential" — the main source of large counts.
 *  This card lists them, biggest effect first, with a direct way to enter the versions. */
function VersionsCard({ products, admin, onEdit }: { products: Product[]; admin: boolean; onEdit: (p: Product) => void }) {
  const qc = useQueryClient()
  const keep = useMutation({
    mutationFn: (p: Product) => api<Product>(`/api/products/${p.id}`, { method: 'PATCH', json: { update_window_days: DEFAULT_WINDOW } }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['products'] })
      void qc.invalidateQueries({ queryKey: ['vulnerabilities'] })
      void qc.invalidateQueries({ queryKey: ['dashboard'] })
    },
  })
  const missing = products
    .filter(
      (p) => p.enabled && !p.is_cloud_service && p.deployed_versions.length === 0 && p.update_window_days == null && (p.match_counts.potential ?? 0) > 0,
    )
    .sort((a, b) => (b.match_counts.potential ?? 0) - (a.match_counts.potential ?? 0))
  if (!missing.length) return null
  const total = missing.reduce((n, p) => n + (p.match_counts.potential ?? 0), 0)
  return (
    <Card className="grid gap-3 border-primary/40 p-4">
      <div>
        <h2 className="font-medium">Make the numbers exact: enter the versions you run</h2>
        <p className="text-sm text-muted-foreground">
          {nf.format(total)} matches are only <em>potential</em>, because these products have no deployed version. With your
          version (e.g. the Windows build from <code>winver</code>), vulnerabilities already fixed in it disappear and the rest
          become <em>confirmed</em>. The edit dialog suggests the current fixed builds.
          {admin && (
            <>
              {' '}
              For products that update themselves (Chrome, Edge, Microsoft 365 Apps) or that you patch every month,{' '}
              <strong>Kept current</strong> is enough: updates older than {DEFAULT_WINDOW} days count as installed.
            </>
          )}
        </p>
        {keep.isError && <Alert>{keep.error instanceof ApiError ? keep.error.message : 'Could not save.'}</Alert>}
      </div>
      <ul className="grid gap-1.5 sm:grid-cols-2">
        {missing.map((p) => (
          <li key={p.id} className="flex items-center gap-2 rounded-md border px-3 py-1.5 text-sm">
            <span className="min-w-0 flex-1 truncate">{p.name}</span>
            <Link to={`/security?product_id=${p.id}&confidence=potential&focus=all`} className="text-xs text-muted-foreground hover:underline">
              {nf.format(p.match_counts.potential ?? 0)} potential
            </Link>
            {admin && (
              <>
                <Button size="sm" variant="outline" disabled={keep.isPending} onClick={() => keep.mutate(p)} title={`Updates installed within ${DEFAULT_WINDOW} days`}>
                  {keep.isPending && keep.variables?.id === p.id ? 'Saving…' : 'Kept current'}
                </Button>
                <Button size="sm" variant="outline" onClick={() => onEdit(p)}>
                  Enter versions
                </Button>
              </>
            )}
          </li>
        ))}
      </ul>
    </Card>
  )
}

const nf = new Intl.NumberFormat('de-CH')
const DEFAULT_WINDOW = 30

export function ProductsPage() {
  const { user } = useAuth()
  const admin = isAdmin(user)
  const qc = useQueryClient()
  const products = useQuery({ queryKey: ['products'], queryFn: () => api<Product[]>('/api/products') })
  const [editing, setEditing] = useState<Product | null | 'new'>(null)
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['products'] })
    void qc.invalidateQueries({ queryKey: ['vulnerabilities'] })
    void qc.invalidateQueries({ queryKey: ['dashboard'] })
  }
  const patch = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) => api<Product>(`/api/products/${id}`, { method: 'PATCH', json: { enabled } }),
    onSuccess: refresh,
  })
  const remove = useMutation({ mutationFn: (id: number) => api(`/api/products/${id}`, { method: 'DELETE' }), onSuccess: refresh })

  return (
    <>
      <PageHeader
        title="Monitored Products"
        description="Your inventory. Vulnerabilities are matched against it by CPE, MSRC product name, version and alias."
        actions={
          admin ? (
            <Button variant="outline" size="sm" onClick={() => setEditing('new')}>
              <Plus /> Add product
            </Button>
          ) : undefined
        }
      />
      {products.isError && <Alert>Could not load products: {(products.error as Error).message}</Alert>}
      {products.data && <VersionsCard products={products.data} admin={admin} onEdit={setEditing} />}
      <div className="grid gap-3 md:grid-cols-2">
        {products.data?.map((p) => (
          <Card key={p.id} className={`grid gap-2 p-4 ${p.enabled ? '' : 'opacity-60'}`}>
            <div className="flex items-start gap-2">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{p.name}</span>
                  {p.is_cloud_service && (
                    <Badge variant="outline">
                      <Cloud className="size-3" /> cloud
                    </Badge>
                  )}
                  {p.version_source === 'intune' && (
                    <Badge variant="outline" title={`Intune patterns: ${p.intune_patterns.join(', ')}`}>
                      <MonitorSmartphone className="size-3" /> Intune
                    </Badge>
                  )}
                </div>
                <div className="text-xs text-muted-foreground">{p.vendor}</div>
              </div>
              {admin ? (
                <>
                  <Switch label={`Monitor ${p.name}`} checked={p.enabled} onChange={(v) => patch.mutate({ id: p.id, enabled: v })} />
                  <Button variant="ghost" size="icon" aria-label={`Edit ${p.name}`} onClick={() => setEditing(p)}>
                    <Pencil />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`Delete ${p.name}`}
                    onClick={() => window.confirm(`Delete “${p.name}” and its matches?`) && remove.mutate(p.id)}
                  >
                    <Trash2 />
                  </Button>
                </>
              ) : (
                !p.enabled && <Badge variant="outline">not monitored</Badge>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              {(['confirmed', 'potential', 'unconfirmed'] as Confidence[]).map((c) =>
                p.match_counts[c] ? (
                  <Link key={c} to={`/security?product_id=${p.id}&confidence=${c}`} className="inline-flex items-center gap-1 hover:underline">
                    <ConfidenceBadge value={c} /> {p.match_counts[c]}
                  </Link>
                ) : null,
              )}
              {!Object.keys(p.match_counts).length && <span className="text-muted-foreground">No matches</span>}
            </div>
            <div className="grid gap-0.5 text-xs text-muted-foreground">
              <div>
                Versions:{' '}
                {p.deployed_versions.length ? (
                  <span className="text-foreground">
                    {p.deployed_versions.map((v) => (p.version_devices?.[v] ? `${v} (${p.version_devices[v]})` : v)).join(', ')}
                  </span>
                ) : p.version_source === 'intune' ? (
                  'none reported by Intune yet'
                ) : p.update_window_days != null ? (
                  <span className="text-foreground">kept current — updates within {p.update_window_days} days</span>
                ) : (
                  'not entered — matches stay “potential”'
                )}
              </div>
              {p.version_source === 'intune' && (
                <div>{p.versions_synced_at ? `From Intune, ${formatDateTime(p.versions_synced_at)} · (n) = devices` : 'Waiting for the first Intune sync'}</div>
              )}
              <div className="truncate">CPE: {p.cpe_patterns.join(', ') || '—'}</div>
              <div className="truncate">MSRC: {p.msrc_product_patterns.join(', ') || '—'}</div>
              {p.notes && <div>{p.notes}</div>}
            </div>
          </Card>
        ))}
      </div>
      {editing && <ProductDialog key={editing === 'new' ? 'new' : editing.id} product={editing === 'new' ? null : editing} onClose={() => setEditing(null)} />}
    </>
  )
}
