import { CalendarRange } from 'lucide-react'
import { useSearchParams } from 'react-router'
import { Select } from '@/components/common'
import { Input } from '@/components/ui/form'
import { RANGE_PRESETS, isPreset, type RangePreset, rangeText, resolveRange } from '@/lib/timeRange'

/**
 * Time-frame filter for a page: a preset ("Last 30 days", "Last quarter" …) or a custom from–to range,
 * stored in the URL so it works with links, the back button and saved views.
 */
export function TimeRangeFilter({
  fromKey = 'date_from',
  toKey = 'date_to',
  defaultPreset = null,
  allowAll = true,
  label = 'Time frame',
}: {
  fromKey?: string
  toKey?: string
  /** used when the URL has no time frame; null = any time */
  defaultPreset?: RangePreset | null
  /** offer "Any time" */
  allowAll?: boolean
  label?: string
}) {
  const [params, setParams] = useSearchParams()
  const r = resolveRange(params, fromKey, toKey, defaultPreset)
  const custom = !r.preset && (params.get('range') === 'custom' || !!r.from || !!r.to || !allowAll)
  const value = r.preset ?? (custom ? 'custom' : 'all')

  const update = (fn: (next: URLSearchParams) => void) => {
    const next = new URLSearchParams(params)
    fn(next)
    next.delete('page')
    setParams(next, { replace: true })
  }
  const choose = (v: string) =>
    update((next) => {
      next.delete('range')
      next.delete(fromKey)
      next.delete(toKey)
      if (v === 'custom') {
        // start from the dates shown so far
        next.set('range', 'custom')
        if (r.from) next.set(fromKey, r.from)
        if (r.to) next.set(toKey, r.to)
      } else if (v === 'all') {
        if (defaultPreset) next.set('range', 'all')
      } else if (isPreset(v) && v !== defaultPreset) {
        next.set('range', v)
      }
    })
  const setDate = (key: string, v: string) =>
    update((next) => {
      next.set('range', 'custom')
      // keep the other end of the current time frame when switching from a preset
      if (r.from && !next.has(fromKey)) next.set(fromKey, r.from)
      if (r.to && !next.has(toKey)) next.set(toKey, r.to)
      if (v) next.set(key, v)
      else next.delete(key)
    })

  return (
    <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={label}>
      <CalendarRange className="size-4 text-muted-foreground" aria-hidden />
      <Select aria-label={label} value={value} onChange={(e) => choose(e.target.value)}>
        {allowAll && <option value="all">Any time</option>}
        {RANGE_PRESETS.map((p) => (
          <option key={p.key} value={p.key}>
            {p.label}
          </option>
        ))}
        <option value="custom">Custom range…</option>
      </Select>
      {custom ? (
        <>
          <Input
            type="date"
            aria-label="From"
            className="w-auto"
            value={r.from ?? ''}
            max={r.to ?? undefined}
            onChange={(e) => setDate(fromKey, e.target.value)}
          />
          <span className="text-sm text-muted-foreground">–</span>
          <Input
            type="date"
            aria-label="To"
            className="w-auto"
            value={r.to ?? ''}
            min={r.from ?? undefined}
            onChange={(e) => setDate(toKey, e.target.value)}
          />
        </>
      ) : (
        r.preset && <span className="text-xs text-muted-foreground">{rangeText(r)}</span>
      )}
    </div>
  )
}
