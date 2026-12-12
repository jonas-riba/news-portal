import { Database, ExternalLink, Lock, Newspaper, ShieldX } from 'lucide-react'
import { Badge } from '@/components/ui/card'
import type { Incident, IncidentKind, IncidentVerification } from '@/lib/api'
import { formatDateTime, safeHref } from '@/lib/utils'

export const KIND_LABEL: Record<IncidentKind, string> = {
  breach: 'Data breach',
  ransomware: 'Ransomware',
  attack: 'Cyberattack',
}

const VERIFICATION: Record<IncidentVerification, { label: string; variant: 'success' | 'warning' | 'default' | 'outline'; help: string }> = {
  verified: { label: 'Verified breach', variant: 'success', help: 'Confirmed by Have I Been Pwned' },
  claimed: { label: 'Claimed by attackers — unverified', variant: 'warning', help: 'Posted on a ransomware leak site; not confirmed by the victim' },
  reported: { label: 'Reported in the news', variant: 'default', help: 'Covered by a security newsroom' },
  unverified: { label: 'Unverified', variant: 'outline', help: 'Listed by the source without verification' },
}

export function VerificationBadge({ value }: { value: IncidentVerification }) {
  const m = VERIFICATION[value]
  return (
    <Badge variant={m.variant} title={m.help}>
      {m.label}
    </Badge>
  )
}

export function KindBadge({ kind }: { kind: IncidentKind }) {
  const icon = kind === 'ransomware' ? <Lock className="size-3" /> : kind === 'breach' ? <Database className="size-3" /> : <ShieldX className="size-3" />
  return (
    <Badge variant={kind === 'ransomware' ? 'destructive' : 'outline'}>
      {icon}
      {KIND_LABEL[kind]}
    </Badge>
  )
}

const nf = new Intl.NumberFormat('de-CH')

export function IncidentCard({ i }: { i: Incident }) {
  return (
    <div className="grid gap-1.5">
      <div className="flex flex-wrap items-center gap-1.5">
        <KindBadge kind={i.kind} />
        <VerificationBadge value={i.verification} />
        {i.country && <Badge variant="outline">{i.country}</Badge>}
        {i.sector && <Badge variant="outline">{i.sector}</Badge>}
        <span className="ml-auto text-xs text-muted-foreground">{formatDateTime(i.disclosed_at)}</span>
      </div>
      <a href={safeHref(i.url)} target="_blank" rel="noreferrer noopener" className="font-medium hover:text-primary hover:underline">
        {i.organisation && i.kind !== 'attack' ? i.organisation : i.title}
        <ExternalLink className="ml-1 inline size-3.5 align-baseline opacity-60" />
      </a>
      {i.organisation && i.kind === 'attack' && <div className="text-xs text-muted-foreground">Organisation: {i.organisation}</div>}
      {i.summary && <p className="text-sm text-muted-foreground">{i.summary}</p>}
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
        {i.threat_actor && <span>Group: <span className="text-foreground">{i.threat_actor}</span></span>}
        {i.records_affected != null && <span>Accounts affected: <span className="text-foreground">{nf.format(i.records_affected)}</span></span>}
        {i.occurred_at && <span>Occurred: {formatDateTime(i.occurred_at)}</span>}
        {i.domain && <span>{i.domain}</span>}
        <span className="inline-flex items-center gap-1">
          <Newspaper className="size-3" /> {i.source_name}
        </span>
      </div>
      {(i.also_reported ?? []).length > 0 && (
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
          <span>Also reported by:</span>
          {i.also_reported.map((a) => (
            <a
              key={a.url}
              href={safeHref(a.url)}
              target="_blank"
              rel="noreferrer noopener"
              title={`${a.title} · ${VERIFICATION[a.verification as IncidentVerification]?.label ?? a.verification} · ${formatDateTime(a.disclosed_at)}`}
              className="inline-flex items-center gap-0.5 text-foreground hover:text-primary hover:underline"
            >
              {a.source_name}
              <ExternalLink className="size-3 opacity-60" />
            </a>
          ))}
        </div>
      )}
      {i.data_classes.length > 0 && (
        <div className="flex flex-wrap gap-1">
          {i.data_classes.slice(0, 8).map((d) => (
            <Badge key={d} variant="outline">
              {d}
            </Badge>
          ))}
        </div>
      )}
    </div>
  )
}
