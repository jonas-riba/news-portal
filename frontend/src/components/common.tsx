import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertOctagon, AlertTriangle, CircleDot, Minus, Play } from 'lucide-react'
import type { ComponentProps, ReactNode } from 'react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Badge, Card } from '@/components/ui/card'
import { ApiError, api, type CollectionRun, type Importance, isAdmin, type RunStatus } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { cn } from '@/lib/utils'

/** Category labels — mirrors backend app/news/categorize.py CATEGORIES. */
export const CATEGORY_LABELS: Record<string, string> = {
  intune: 'Intune',
  teams: 'Teams',
  'teams-phone': 'Teams Phone',
  sharepoint: 'SharePoint',
  onedrive: 'OneDrive',
  'm365-apps': 'M365 Apps / Office',
  windows: 'Windows 10/11',
  'windows-server': 'Windows Server',
  exchange: 'Exchange / Outlook',
  entra: 'Entra ID',
  defender: 'Defender / Security',
  edge: 'Edge',
  copilot: 'Copilot / AI',
  'm365-general': 'M365 general',
  uncategorised: 'Uncategorised',
}

const IMPORTANCE: Record<Importance, { label: string; variant: 'destructive' | 'warning' | 'default' | 'outline'; icon: ReactNode }> = {
  critical: { label: 'Critical', variant: 'destructive', icon: <AlertOctagon className="size-3" /> },
  high: { label: 'High', variant: 'warning', icon: <AlertTriangle className="size-3" /> },
  normal: { label: 'Normal', variant: 'default', icon: <CircleDot className="size-3" /> },
  low: { label: 'Low', variant: 'outline', icon: <Minus className="size-3" /> },
}

export function ImportanceBadge({ value }: { value: Importance }) {
  const m = IMPORTANCE[value]
  return (
    <Badge variant={m.variant} title={`Importance: ${m.label}`}>
      {m.icon}
      {m.label}
    </Badge>
  )
}

const RUN_STATUS: Record<RunStatus, { label: string; variant: 'success' | 'warning' | 'destructive' | 'default' | 'outline' }> = {
  queued: { label: 'Queued', variant: 'outline' },
  running: { label: 'Running', variant: 'default' },
  succeeded: { label: 'Succeeded', variant: 'success' },
  partial: { label: 'Partial', variant: 'warning' },
  failed: { label: 'Failed', variant: 'destructive' },
  interrupted: { label: 'Interrupted', variant: 'destructive' },
}

export function RunStatusBadge({ status }: { status: RunStatus }) {
  const m = RUN_STATUS[status]
  return <Badge variant={m.variant}>{m.label}</Badge>
}

export function CategoryBadges({ categories, max = 4 }: { categories: string[]; max?: number }) {
  return (
    <>
      {categories.slice(0, max).map((c) => (
        <Badge key={c} variant="outline">
          {CATEGORY_LABELS[c] ?? c}
        </Badge>
      ))}
      {categories.length > max && <Badge variant="outline">+{categories.length - max}</Badge>}
    </>
  )
}

export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {description && <p className="mt-1 text-sm text-muted-foreground">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  )
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = 'default',
}: {
  label: string
  value: ReactNode
  hint?: ReactNode
  icon?: ReactNode
  tone?: 'default' | 'warning' | 'destructive' | 'muted'
}) {
  return (
    <Card className="p-4">
      <div className="flex items-center justify-between gap-2 text-sm text-muted-foreground">
        <span>{label}</span>
        {icon}
      </div>
      <div
        className={cn(
          'mt-2 text-2xl font-semibold tabular-nums',
          tone === 'warning' && 'text-warning',
          tone === 'destructive' && 'text-destructive',
          tone === 'muted' && 'text-base font-medium text-muted-foreground',
        )}
      >
        {value}
      </div>
      {hint && <div className="mt-1 text-xs text-muted-foreground">{hint}</div>}
    </Card>
  )
}

export function EmptyState({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <Card className="flex flex-col items-center gap-2 px-6 py-12 text-center">
      {icon && <div className="text-muted-foreground">{icon}</div>}
      <div className="font-medium">{title}</div>
      {children && <div className="max-w-md text-sm text-muted-foreground">{children}</div>}
    </Card>
  )
}

export function Select({ className, ...props }: ComponentProps<'select'>) {
  return (
    <select
      className={cn(
        'h-9 rounded-md border border-input bg-card px-2 text-sm outline-none focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/30',
        className,
      )}
      {...props}
    />
  )
}

export function Switch({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        'relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:opacity-50',
        checked ? 'bg-primary' : 'bg-input',
      )}
    >
      <span className={cn('inline-block size-4 rounded-full bg-white shadow transition-transform', checked ? 'translate-x-4.5' : 'translate-x-0.5')} />
    </button>
  )
}

/** "Run collection now" — queues a manual run; the worker starts it within ~20 s. */
export function RunNowButton({ size = 'sm' }: { size?: 'sm' | 'default' }) {
  const { user } = useAuth()
  const qc = useQueryClient()
  const [message, setMessage] = useState<string | null>(null)
  const m = useMutation({
    mutationFn: () => api<CollectionRun>('/api/collection/runs', { method: 'POST' }),
    onSuccess: (run) => {
      setMessage(`Run #${run.id} queued — the worker starts it within a few seconds.`)
      void qc.invalidateQueries({ queryKey: ['collection-runs'] })
      void qc.invalidateQueries({ queryKey: ['dashboard'] })
    },
    onError: (e) => setMessage(e instanceof ApiError ? e.message : 'Could not start a collection.'),
  })
  if (!isAdmin(user)) return null
  return (
    <span className="inline-flex flex-col items-end gap-1">
      <Button size={size} onClick={() => m.mutate()} disabled={m.isPending}>
        <Play /> Run collection now
      </Button>
      {message && (
        <span className="text-xs text-muted-foreground" role="status">
          {message}
        </span>
      )}
    </span>
  )
}
