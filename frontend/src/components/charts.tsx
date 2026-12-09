/**
 * Small dependency-free SVG charts for the Trends page.
 *
 * Follows the portal's chart rules: one y-axis, thin marks (2px lines, ≤24px bars with a rounded data
 * end and a 2px surface gap), recessive hairline grid, a legend for ≥2 series plus direct end labels,
 * text in text colours (never the series colour), a hover/focus readout, and a table view for every
 * chart so no value depends on colour or hovering.
 */
import { type KeyboardEvent, type PointerEvent, useEffect, useRef, useState } from 'react'
import { cn } from '@/lib/utils'

export interface Series {
  key: string
  label: string
  /** CSS colour, e.g. var(--series-1) — assigned per entity, never by rank. */
  color: string
  values: (number | null)[]
}

const H = 220
const M = { top: 12, right: 56, bottom: 26, left: 40 }

/** Clean tick values (0, 5, 10 / 0, 50, 100 …) covering 0..max. Whole numbers only — all charts show counts. */
export function niceTicks(max: number, count = 4): number[] {
  if (!(max > 0)) return [0, 1]
  const raw = max / count
  const mag = 10 ** Math.floor(Math.log10(raw))
  const steps = (mag < 10 ? [1, 2, 5, 10] : [1, 2, 2.5, 5, 10]).map((m) => Math.max(1, m * mag))
  const step = steps.find((s) => s >= raw) ?? 10 * mag
  const top = Math.ceil(max / step) * step
  const ticks: number[] = []
  for (let v = 0; v <= top + step / 2; v += step) ticks.push(Math.round(v * 1000) / 1000)
  return ticks
}

const fmt = (n: number) => n.toLocaleString('de-CH')

const monthName = (iso: string, month: 'short' | 'long') =>
  new Date(`${iso.slice(0, 7)}-01T12:00:00`).toLocaleDateString('en-GB', { month, year: month === 'short' ? '2-digit' : 'numeric' })

/** Axis label of a period start date (YYYY-MM-DD): "12-07" for weeks, "Mar 26" for months. */
export function periodTick(iso: string, bucket: 'week' | 'month'): string {
  return bucket === 'week' ? iso.slice(5) : monthName(iso, 'short')
}

export function periodTitle(iso: string, bucket: 'week' | 'month'): string {
  return bucket === 'week' ? `Week of ${iso}` : monthName(iso, 'long')
}

function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null)
  const [width, setWidth] = useState(640)
  useEffect(() => {
    if (!ref.current) return
    const ro = new ResizeObserver(([e]) => e && setWidth(Math.max(280, Math.round(e.contentRect.width))))
    ro.observe(ref.current)
    return () => ro.disconnect()
  }, [])
  return [ref, width] as const
}

export function Legend({ series, kind }: { series: Series[]; kind: 'line' | 'bar' }) {
  if (series.length < 2) return null
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground" aria-label="Legend">
      {series.map((s) => (
        <li key={s.key} className="flex items-center gap-1.5">
          {kind === 'line' ? (
            <span className="h-0.5 w-4 rounded-full" style={{ background: s.color }} aria-hidden="true" />
          ) : (
            <span className="size-2.5 rounded-sm" style={{ background: s.color }} aria-hidden="true" />
          )}
          {s.label}
        </li>
      ))}
    </ul>
  )
}

function Tooltip({ x, width, title, rows }: { x: number; width: number; title: string; rows: { s: Series; v: number | null }[] }) {
  const left = Math.min(Math.max(x + 12, 0), width - 180)
  return (
    <div
      className="pointer-events-none absolute top-1 z-10 w-44 rounded-md border bg-card px-2.5 py-2 text-xs shadow-md"
      style={{ left: x + 12 > width - 180 ? x - 192 : left }}
      role="status"
    >
      <div className="mb-1 text-muted-foreground">{title}</div>
      {rows.map(({ s, v }) => (
        <div key={s.key} className="flex items-center gap-2">
          <span className="h-0.5 w-3 shrink-0 rounded-full" style={{ background: s.color }} aria-hidden="true" />
          <span className="font-semibold tabular-nums">{v == null ? '—' : fmt(v)}</span>
          <span className="truncate text-muted-foreground">{s.label}</span>
        </div>
      ))}
    </div>
  )
}

/** Keyboard + pointer index tracking shared by both charts. */
function useCursor(n: number) {
  const [i, setI] = useState<number | null>(null)
  const onKey = (e: KeyboardEvent) => {
    if (!n) return
    if (e.key === 'ArrowRight') setI((c) => Math.min(n - 1, (c ?? -1) + 1))
    else if (e.key === 'ArrowLeft') setI((c) => Math.max(0, (c ?? n) - 1))
    else if (e.key === 'Escape') setI(null)
    else return
    e.preventDefault()
  }
  return { i, setI, onKey }
}

export function LineChart({ labels, series, ariaLabel }: { labels: string[]; series: Series[]; ariaLabel: string }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const { i, setI, onKey } = useCursor(labels.length)
  const max = Math.max(0, ...series.flatMap((s) => s.values.filter((v): v is number => v != null)))
  const ticks = niceTicks(max)
  const top = ticks[ticks.length - 1] ?? 1
  const iw = width - M.left - M.right
  const ih = H - M.top - M.bottom
  const x = (k: number) => M.left + (labels.length <= 1 ? iw / 2 : (k / (labels.length - 1)) * iw)
  const y = (v: number) => M.top + ih - (v / top) * ih

  function onMove(e: PointerEvent<SVGSVGElement>) {
    const r = e.currentTarget.getBoundingClientRect()
    const px = ((e.clientX - r.left) / r.width) * width
    const k = labels.length <= 1 ? 0 : Math.round(((px - M.left) / iw) * (labels.length - 1))
    setI(Math.max(0, Math.min(labels.length - 1, k)))
  }

  // End labels: the last value of each series, nudged apart only by hiding colliding ones (legend + table carry them).
  const ends = series
    .map((s) => {
      let k = s.values.length - 1
      while (k >= 0 && s.values[k] == null) k--
      return k >= 0 ? { s, k, v: s.values[k] as number } : null
    })
    .filter((e): e is { s: Series; k: number; v: number } => e !== null)
    .sort((a, b) => y(a.v) - y(b.v))
  const placed: number[] = []
  const endLabels = ends.filter((e) => {
    const py = y(e.v)
    if (placed.some((p) => Math.abs(p - py) < 13)) return false
    placed.push(py)
    return true
  })
  const tickEvery = Math.max(1, Math.ceil(labels.length / Math.max(2, Math.floor(iw / 80))))

  return (
    <div ref={ref} className="relative">
      <svg
        viewBox={`0 0 ${width} ${H}`}
        width="100%"
        height={H}
        role="img"
        aria-label={ariaLabel}
        tabIndex={0}
        onPointerMove={onMove}
        onPointerLeave={() => setI(null)}
        onKeyDown={onKey}
        onBlur={() => setI(null)}
        className="touch-none outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
      >
        {ticks.map((t) => (
          <g key={t}>
            <line x1={M.left} x2={width - M.right} y1={y(t)} y2={y(t)} stroke="var(--chart-grid)" strokeWidth={1} />
            <text x={M.left - 6} y={y(t)} dy="0.32em" textAnchor="end" className="fill-muted-foreground text-[11px] tabular-nums">
              {fmt(t)}
            </text>
          </g>
        ))}
        {labels.map((l, k) =>
          k % tickEvery === 0 || k === labels.length - 1 ? (
            <text key={l} x={x(k)} y={H - 6} textAnchor="middle" className="fill-muted-foreground text-[11px]">
              {l.slice(5)}
            </text>
          ) : null,
        )}
        {series.map((s) => {
          let d = ''
          s.values.forEach((v, k) => {
            if (v == null) return
            d += `${d && s.values[k - 1] != null ? 'L' : 'M'}${x(k)},${y(v)}`
          })
          return <path key={s.key} d={d} fill="none" stroke={s.color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
        })}
        {i !== null && <line x1={x(i)} x2={x(i)} y1={M.top} y2={M.top + ih} stroke="var(--color-muted-foreground)" strokeWidth={1} opacity={0.5} />}
        {series.map((s) => {
          const k = i ?? (labels.length === 1 ? 0 : -1)
          const v = k >= 0 ? s.values[k] : null
          return v == null ? null : <circle key={s.key} cx={x(k)} cy={y(v)} r={4} fill={s.color} stroke="var(--color-card)" strokeWidth={2} />
        })}
        {endLabels.map((e) => (
          <text key={e.s.key} x={x(e.k) + 8} y={y(e.v)} dy="0.32em" className="fill-foreground text-[11px] font-semibold tabular-nums">
            {fmt(e.v)}
          </text>
        ))}
      </svg>
      {i !== null && (
        <Tooltip x={(x(i) / width) * (ref.current?.clientWidth ?? width)} width={ref.current?.clientWidth ?? width} title={labels[i] ?? ''} rows={series.map((s) => ({ s, v: s.values[i] ?? null }))} />
      )}
    </div>
  )
}

/** Weekly columns: grouped (side by side) or stacked (parts of one total). */
export function BarChart({
  labels,
  series,
  stacked = false,
  ariaLabel,
  partial = [],
  bucket = 'week',
}: {
  labels: string[]
  series: Series[]
  stacked?: boolean
  ariaLabel: string
  /** per label: the period is cut by the time frame or not over yet (marked with *) */
  partial?: boolean[]
  bucket?: 'week' | 'month'
}) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const { i, setI, onKey } = useCursor(labels.length)
  const totals = labels.map((_, k) => series.reduce((a, s) => a + (s.values[k] ?? 0), 0))
  const max = stacked ? Math.max(0, ...totals) : Math.max(0, ...series.flatMap((s) => s.values.map((v) => v ?? 0)))
  const ticks = niceTicks(max)
  const top = ticks[ticks.length - 1] ?? 1
  const iw = width - M.left - 12
  const ih = H - M.top - M.bottom
  const band = iw / Math.max(1, labels.length)
  const groups = stacked ? 1 : series.length
  const barW = Math.min(24, Math.max(3, (band * 0.7 - (groups - 1) * 2) / groups))
  const y = (v: number) => M.top + ih - (v / top) * ih
  const tickEvery = Math.max(1, Math.ceil(labels.length / Math.max(2, Math.floor(iw / 70))))

  /** Column with 4px rounded data end, square at the baseline. */
  const col = (x0: number, y0: number, w: number, h: number, round: boolean) => {
    if (h <= 0) return ''
    const r = round ? Math.min(4, w / 2, h) : 0
    return `M${x0},${y0 + h}V${y0 + r}Q${x0},${y0} ${x0 + r},${y0}H${x0 + w - r}Q${x0 + w},${y0} ${x0 + w},${y0 + r}V${y0 + h}Z`
  }

  return (
    <div ref={ref} className="relative">
      <svg
        viewBox={`0 0 ${width} ${H}`}
        width="100%"
        height={H}
        role="img"
        aria-label={ariaLabel}
        tabIndex={0}
        onKeyDown={onKey}
        onPointerLeave={() => setI(null)}
        onBlur={() => setI(null)}
        className="touch-none outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
      >
        {ticks.map((t) => (
          <g key={t}>
            <line x1={M.left} x2={width - 12} y1={y(t)} y2={y(t)} stroke="var(--chart-grid)" strokeWidth={1} />
            <text x={M.left - 6} y={y(t)} dy="0.32em" textAnchor="end" className="fill-muted-foreground text-[11px] tabular-nums">
              {fmt(t)}
            </text>
          </g>
        ))}
        {labels.map((l, k) => {
          const cx = M.left + band * k + band / 2
          const groupW = groups * barW + (groups - 1) * 2
          let acc = 0
          return (
            <g key={l} opacity={i === null || i === k ? 1 : 0.55}>
              {/* hit target: the whole band */}
              <rect x={M.left + band * k} y={M.top} width={band} height={ih} fill="transparent" onPointerEnter={() => setI(k)} />
              {series.map((s, si) => {
                const v = s.values[k] ?? 0
                if (stacked) {
                  const y0 = y(acc + v)
                  const h = y(acc) - y0 - (acc > 0 ? 2 : 0) // 2px surface gap between segments
                  acc += v
                  const isTop = series.slice(si + 1).every((o) => !(o.values[k] ?? 0))
                  return <path key={s.key} d={col(cx - barW / 2, y0, barW, h, isTop)} fill={s.color} pointerEvents="none" />
                }
                const x0 = cx - groupW / 2 + si * (barW + 2)
                return <path key={s.key} d={col(x0, y(v), barW, y(0) - y(v), true)} fill={s.color} pointerEvents="none" />
              })}
              {(k % tickEvery === 0 || k === labels.length - 1) && (
                <text x={cx} y={H - 6} textAnchor="middle" className="fill-muted-foreground text-[11px]">
                  {periodTick(l, bucket)}
                  {partial[k] ? '*' : ''}
                </text>
              )}
            </g>
          )
        })}
      </svg>
      {i !== null && (
        <Tooltip
          x={((M.left + band * i + band / 2) / width) * (ref.current?.clientWidth ?? width)}
          width={ref.current?.clientWidth ?? width}
          title={`${periodTitle(labels[i] ?? '', bucket)}${partial[i] ? ' (partly)' : ''}${stacked ? ` · ${fmt(totals[i] ?? 0)} total` : ''}`}
          rows={series.map((s) => ({ s, v: s.values[i] ?? null }))}
        />
      )}
    </div>
  )
}

/** The accessible table behind a chart (collapsed by default). */
export function ChartTable({ labels, series, labelHeader }: { labels: string[]; series: Series[]; labelHeader: string }) {
  return (
    <details className="text-xs">
      <summary className="cursor-pointer text-muted-foreground hover:text-foreground">Show as table</summary>
      <div className="mt-2 max-h-64 overflow-auto rounded-md border">
        <table className="w-full tabular-nums">
          <thead className="sticky top-0 bg-card text-left text-muted-foreground">
            <tr>
              <th className="px-2 py-1 font-medium">{labelHeader}</th>
              {series.map((s) => (
                <th key={s.key} className="px-2 py-1 text-right font-medium">
                  {s.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y">
            {labels.map((l, k) => (
              <tr key={l}>
                <td className="px-2 py-1">{l}</td>
                {series.map((s) => (
                  <td key={s.key} className={cn('px-2 py-1 text-right')}>
                    {s.values[k] == null ? '—' : fmt(s.values[k] as number)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  )
}
