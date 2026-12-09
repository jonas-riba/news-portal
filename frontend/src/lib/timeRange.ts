/**
 * Time frames for filters: quick presets (relative to today, so a saved view "Last 30 days" keeps moving)
 * or a custom from–to range. In the URL a preset is `range=30d`; a custom range is the page's own
 * from / to parameters (e.g. `date_from` / `date_to`).
 */

export const RANGE_PRESETS = [
  { key: '7d', label: 'Last 7 days' },
  { key: '30d', label: 'Last 30 days' },
  { key: '90d', label: 'Last 90 days' },
  { key: '180d', label: 'Last 6 months' },
  { key: '365d', label: 'Last 12 months' },
  { key: 'this-month', label: 'This month' },
  { key: 'last-month', label: 'Last month' },
  { key: 'this-quarter', label: 'This quarter' },
  { key: 'last-quarter', label: 'Last quarter' },
  { key: 'this-year', label: 'This year' },
  { key: 'last-year', label: 'Last year' },
] as const

export type RangePreset = (typeof RANGE_PRESETS)[number]['key']

export interface TimeRange {
  /** the preset in use, null for a custom range or "any time" */
  preset: RangePreset | null
  from: string | null
  to: string | null
}

export function isoDate(d: Date): string {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

const day = (y: number, m: number, d: number) => isoDate(new Date(y, m, d))

export function isPreset(key: string | null | undefined): key is RangePreset {
  return RANGE_PRESETS.some((p) => p.key === key)
}

/** Inclusive from / to dates of a preset, relative to `today`. */
export function presetDates(key: RangePreset, today = new Date()): { from: string; to: string } {
  const y = today.getFullYear()
  const m = today.getMonth()
  const to = isoDate(today)
  const days = /^(\d+)d$/.exec(key)
  if (days) return { from: isoDate(new Date(y, m, today.getDate() - Number(days[1]) + 1)), to }
  const q = Math.floor(m / 3) * 3
  switch (key) {
    case 'this-month':
      return { from: day(y, m, 1), to }
    case 'last-month':
      return { from: day(y, m - 1, 1), to: day(y, m, 0) }
    case 'this-quarter':
      return { from: day(y, q, 1), to }
    case 'last-quarter':
      return { from: day(y, q - 3, 1), to: day(y, q, 0) }
    case 'this-year':
      return { from: day(y, 0, 1), to }
    default: // last-year
      return { from: day(y - 1, 0, 1), to: day(y - 1, 11, 31) }
  }
}

/**
 * The time frame selected in the URL. Explicit from / to parameters win over the default preset;
 * `range=all` switches a default preset off; `range=custom` keeps the custom inputs open while empty.
 */
export function resolveRange(
  params: URLSearchParams,
  fromKey = 'date_from',
  toKey = 'date_to',
  defaultPreset: RangePreset | null = null,
  today = new Date(),
): TimeRange {
  const range = params.get('range')
  if (isPreset(range)) return { preset: range, ...presetDates(range, today) }
  const from = params.get(fromKey) || null
  const to = params.get(toKey) || null
  if (from || to || range === 'all' || range === 'custom' || !defaultPreset) return { preset: null, from, to }
  return { preset: defaultPreset, ...presetDates(defaultPreset, today) }
}

/** API query for a page: replaces `range` with the concrete from / to dates. */
export function withRange(params: URLSearchParams, fromKey = 'date_from', toKey = 'date_to', defaultPreset: RangePreset | null = null) {
  const r = resolveRange(params, fromKey, toKey, defaultPreset)
  const q = new URLSearchParams(params)
  q.delete('range')
  q.delete(fromKey)
  q.delete(toKey)
  if (r.from) q.set(fromKey, r.from)
  if (r.to) q.set(toKey, r.to)
  return q
}

/** "1 Nov 2026 – 30 Nov 2026" (or open-ended). */
export function rangeText(r: { from: string | null; to: string | null }): string {
  const f = (s: string) => new Date(`${s}T12:00:00`).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
  if (r.from && r.to) return r.from === r.to ? f(r.from) : `${f(r.from)} – ${f(r.to)}`
  if (r.from) return `since ${f(r.from)}`
  if (r.to) return `until ${f(r.to)}`
  return 'any time'
}
