import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Cloud, Pencil, Plus, Trash2 } from 'lucide-react'
import { type FormEvent, useState } from 'react'
import { Link } from 'react-router'
import { PageHeader, Switch } from '@/components/common'
import { ConfidenceBadge } from '@/components/vuln'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/form'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/overlay'
import { ApiError, api, type Confidence, type Product } from '@/lib/api'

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
          <Area id="p-versions" label="Deployed versions / builds" value={f.versions} onChange={set('versions')}
            help="One per line, e.g. 10.0.26100.4652 or 131.0.6778.86. With versions, matches can be confirmed — or ruled out when you are patched." />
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

export function ProductsPage() {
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
          <Button variant="outline" size="sm" onClick={() => setEditing('new')}>
            <Plus /> Add product
          </Button>
        }
      />
      {products.isError && <Alert>Could not load products: {(products.error as Error).message}</Alert>}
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
                </div>
                <div className="text-xs text-muted-foreground">{p.vendor}</div>
              </div>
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
                Versions: {p.deployed_versions.length ? <span className="text-foreground">{p.deployed_versions.join(', ')}</span> : 'not entered — matches stay “potential”'}
              </div>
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
