import { CalendarClock, CheckCircle2, CircleDot, Clock, Gauge, Monitor, ShieldAlert, ShieldOff, Skull } from 'lucide-react'
import { Badge } from '@/components/ui/card'
import type { Confidence, Severity, Triage, TriageStatus } from '@/lib/api'

const SEVERITY: Record<Severity, { label: string; variant: 'destructive' | 'warning' | 'default' | 'outline' }> = {
  critical: { label: 'Critical', variant: 'destructive' },
  high: { label: 'High', variant: 'warning' },
  medium: { label: 'Medium', variant: 'default' },
  low: { label: 'Low', variant: 'outline' },
  none: { label: 'None', variant: 'outline' },
  unknown: { label: 'Unknown', variant: 'outline' },
}

export function SeverityBadge({ severity, score }: { severity: Severity; score?: number | null }) {
  const m = SEVERITY[severity]
  return (
    <Badge variant={m.variant}>
      {m.label}
      {score != null && <span className="tabular-nums">· {score.toFixed(1)}</span>}
    </Badge>
  )
}

const CONFIDENCE: Record<Confidence, { label: string; variant: 'success' | 'warning' | 'outline'; help: string }> = {
  confirmed: { label: 'Confirmed', variant: 'success', help: 'Structured identifier and affected version (or Microsoft cloud service) match' },
  potential: { label: 'Potential', variant: 'warning', help: 'Structured identifier matches, version could not be checked' },
  unconfirmed: { label: 'Unconfirmed', variant: 'outline', help: 'Only the product name appears in the advisory text' },
}

export function ConfidenceBadge({ value }: { value: Confidence }) {
  const m = CONFIDENCE[value]
  return (
    <Badge variant={m.variant} title={m.help}>
      {m.label}
    </Badge>
  )
}

export function ExploitBadges({ exploited, isKev, disclosed }: { exploited: boolean; isKev: boolean; disclosed?: boolean }) {
  return (
    <>
      {isKev && (
        <Badge variant="destructive" title="Listed in the CISA Known Exploited Vulnerabilities catalog">
          <Skull className="size-3" /> KEV
        </Badge>
      )}
      {exploited && !isKev && (
        <Badge variant="destructive" title="Microsoft reports exploitation in the wild">
          <ShieldAlert className="size-3" /> Exploited
        </Badge>
      )}
      {disclosed && <Badge variant="warning">Publicly disclosed</Badge>}
    </>
  )
}

export const TRIAGE: Record<TriageStatus, { label: string; help: string }> = {
  open: { label: 'Open', help: 'Not yet assessed' },
  in_progress: { label: 'In progress', help: 'Being assessed or patched — still counts as open risk' },
  patched: { label: 'Patched', help: 'Update installed / mitigated' },
  not_affected: { label: 'Not affected', help: 'The vulnerable component or configuration is not used' },
  risk_accepted: { label: 'Risk accepted', help: 'Consciously accepted — reopened automatically if it becomes exploited or more severe' },
}

export function TriageBadge({ triage }: { triage: Triage | null }) {
  const status: TriageStatus = triage?.status ?? 'open'
  const meta = TRIAGE[status]
  const icon = {
    open: <CircleDot className="size-3" />,
    in_progress: <Clock className="size-3" />,
    patched: <CheckCircle2 className="size-3" />,
    not_affected: <ShieldOff className="size-3" />,
    risk_accepted: <ShieldOff className="size-3" />,
  }[status]
  const variant = status === 'patched' || status === 'not_affected' ? 'success' : status === 'in_progress' ? 'default' : 'outline'
  return (
    <Badge variant={variant} title={triage?.note ? `${meta.help}

Note: ${triage.note}` : meta.help}>
      {icon}
      {meta.label}
    </Badge>
  )
}

/** EPSS ≥ 10 % is treated as "likely to be exploited soon" (same threshold as the backend). */
export const HIGH_EPSS = 0.1

export function EpssBadge({ score, percentile }: { score: number | null; percentile?: number | null }) {
  if (score == null) return null
  const pct = score * 100
  const label = pct >= 10 ? pct.toFixed(0) : pct >= 1 ? pct.toFixed(1) : pct.toFixed(2)
  const help =
    `EPSS: ${pct.toFixed(2)} % probability of exploitation activity in the next 30 days` +
    (percentile != null ? ` (higher than ${(percentile * 100).toFixed(1)} % of all CVEs)` : '') +
    ' — FIRST.org Exploit Prediction Scoring System'
  return (
    <Badge variant={score >= HIGH_EPSS ? 'warning' : 'outline'} title={help}>
      <Gauge className="size-3" /> EPSS {label}%
    </Badge>
  )
}

function daysUntil(isoDate: string, today = new Date()): number {
  const [y = 0, m = 1, d = 1] = isoDate.split('-').map(Number)
  const due = Date.UTC(y, m - 1, d)
  const now = Date.UTC(today.getFullYear(), today.getMonth(), today.getDate())
  return Math.round((due - now) / 86_400_000)
}

export function dueText(isoDate: string, today = new Date()): string {
  const n = daysUntil(isoDate, today)
  if (n < 0) return `Overdue ${-n} day${n === -1 ? '' : 's'}`
  if (n === 0) return 'Due today'
  return `Due in ${n} day${n === 1 ? '' : 's'}`
}

export function DueBadge({ due }: { due: string | null }) {
  if (!due) return null
  const n = daysUntil(due)
  const variant = n < 0 ? 'destructive' : n <= 7 ? 'warning' : 'outline'
  return (
    <Badge variant={variant} title={`Remediation due ${due} (policy on the Settings page)`}>
      <CalendarClock className="size-3" /> {dueText(due)}
    </Badge>
  )
}

/** Devices Microsoft Defender reports as exposed to this CVE in your tenant. */
export function DevicesBadge({ count }: { count: number | null | undefined }) {
  if (!count) return null
  return (
    <Badge variant="destructive" title="Microsoft Defender reports this CVE on devices in your tenant">
      <Monitor className="size-3" /> {count} device{count === 1 ? '' : 's'}
    </Badge>
  )
}
