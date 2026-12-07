import { ShieldAlert, Skull } from 'lucide-react'
import { Badge } from '@/components/ui/card'
import type { Confidence, Severity } from '@/lib/api'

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
