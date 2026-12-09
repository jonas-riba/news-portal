import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlarmClock } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Switch } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Alert, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/form'
import { ApiError, api, type SlaPolicy } from '@/lib/api'

const DAYS: { key: keyof SlaPolicy; label: string }[] = [
  { key: 'exploited', label: 'Exploited / KEV' },
  { key: 'critical', label: 'Critical' },
  { key: 'high', label: 'High' },
  { key: 'medium', label: 'Medium / unknown' },
  { key: 'low', label: 'Low' },
]

export function SlaCard() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['sla'], queryFn: () => api<SlaPolicy>('/api/sla') })
  const [p, setP] = useState<SlaPolicy | null>(null)
  useEffect(() => {
    if (q.data && p === null) setP(q.data)
  }, [q.data, p])
  const save = useMutation({
    mutationFn: () => api<SlaPolicy>('/api/sla', { method: 'PUT', json: p }),
    onSuccess: (d) => {
      qc.setQueryData(['sla'], d)
      setP(d)
      void qc.invalidateQueries({ queryKey: ['dashboard'] })
      void qc.invalidateQueries({ queryKey: ['vulnerabilities'] })
    },
  })
  const dirty = !!(p && q.data && JSON.stringify(p) !== JSON.stringify(q.data))

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <AlarmClock className="size-4 text-muted-foreground" /> Remediation due dates
        </CardTitle>
        <CardDescription>
          Days to fix a vulnerability, counted from the day it first matched one of your products. Overdue CVEs appear on the dashboard and in
          the notification digest.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        {q.isError && <Alert>{(q.error as Error).message}</Alert>}
        {p && (
          <>
            <label className="flex items-center gap-2 text-sm">
              <Switch label="Use due dates" checked={p.enabled} onChange={(v) => setP({ ...p, enabled: v })} />
              Use due dates
            </label>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
              {DAYS.map(({ key, label }) => (
                <div key={key} className="grid gap-1">
                  <Label htmlFor={`sla-${key}`} className="text-xs">
                    {label}
                  </Label>
                  <Input
                    id={`sla-${key}`}
                    type="number"
                    min={1}
                    max={730}
                    disabled={!p.enabled}
                    value={String(p[key])}
                    onChange={(e) => setP({ ...p, [key]: Number(e.target.value) })}
                  />
                </div>
              ))}
            </div>
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                className="mt-0.5 size-4 accent-primary"
                checked={p.use_kev_due_date}
                disabled={!p.enabled}
                onChange={(e) => setP({ ...p, use_kev_due_date: e.target.checked })}
              />
              <span>
                Use CISA's due date for known exploited vulnerabilities when it is earlier
                <span className="block text-xs text-muted-foreground">CISA's deadline is binding for US federal agencies — a common benchmark elsewhere.</span>
              </span>
            </label>
            <div className="flex items-center gap-2">
              <Button size="sm" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>
                {save.isPending ? 'Saving…' : 'Save'}
              </Button>
              {save.isError && <span className="text-sm text-destructive">{save.error instanceof ApiError ? save.error.message : 'Could not save.'}</span>}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  )
}
