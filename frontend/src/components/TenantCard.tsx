import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Building2 } from 'lucide-react'
import { Switch } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ApiError, api, type TenantStatus, type TenantSwitches } from '@/lib/api'
import { formatDateTime } from '@/lib/utils'

const SWITCHES: { key: keyof TenantSwitches; label: string; hint: string }[] = [
  { key: 'service_health', label: 'Service health', hint: 'Incidents and advisories (ServiceHealth.Read.All)' },
  { key: 'message_center', label: 'Message center', hint: 'Planned changes and required actions (ServiceMessage.Read.All)' },
  {
    key: 'intune_versions',
    label: 'Deployed versions from Intune',
    hint: 'Fills the versions of products set to "Intune" (DeviceManagementManagedDevices.Read.All)',
  },
  {
    key: 'defender',
    label: 'Defender vulnerability exposure',
    hint: 'Which CVEs are on your devices; confirms matches (WindowsDefenderATP Vulnerability.Read.All, needs Defender for Endpoint P2 or Defender Vulnerability Management)',
  },
]

export function TenantCard() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['tenant-status'], queryFn: () => api<TenantStatus>('/api/tenant/status') })
  const save = useMutation({
    mutationFn: (patch: Partial<TenantSwitches>) => api<TenantSwitches>('/api/tenant/switches', { method: 'PUT', json: patch }),
    onSuccess: (switches) => {
      qc.setQueryData<TenantStatus>(['tenant-status'], (old) => (old ? { ...old, switches } : old))
    },
  })
  const test = useMutation({ mutationFn: () => api<{ results: Record<string, string> }>('/api/tenant/test', { method: 'POST' }) })
  const s = q.data

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Building2 className="size-4 text-muted-foreground" /> Microsoft 365 tenant
        </CardTitle>
        <CardDescription>
          Read-only connection to your own tenant through an Entra app registration (MS_TENANT_ID, MS_CLIENT_ID, MS_CLIENT_SECRET in .env).
          Collected with every scheduled run. Setup: docs/microsoft-tenant.md.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3 text-sm">
        {q.isError && <Alert>{(q.error as Error).message}</Alert>}
        {s && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              {s.configured ? <Badge variant="success">Configured</Badge> : <Badge variant="outline">Not configured</Badge>}
              {s.entra_login && <Badge variant="default">Sign in with Microsoft on</Badge>}
              {s.tenant_id && <span className="font-mono text-xs text-muted-foreground">tenant {s.tenant_id}</span>}
            </div>
            {s.entra_login && (
              <p className="text-xs text-muted-foreground">
                App roles: <code>{s.entra_roles.admin}</code> → admin, <code>{s.entra_roles.reader}</code> → read-only. Users without one of these
                roles cannot sign in.
              </p>
            )}
            <ul className="grid gap-2">
              {SWITCHES.map(({ key, label, hint }) => (
                <li key={key} className="flex items-start gap-2">
                  <Switch
                    label={label}
                    checked={s.switches[key]}
                    disabled={save.isPending}
                    onChange={(v) => save.mutate({ [key]: v })}
                  />
                  <span>
                    {label}
                    <span className="block text-xs text-muted-foreground">{hint}</span>
                  </span>
                </li>
              ))}
            </ul>
            <p className="text-xs text-muted-foreground">
              {s.intune_products} product{s.intune_products === 1 ? '' : 's'} take their versions from Intune
              {s.defender_synced_at && ` · Defender data from ${formatDateTime(s.defender_synced_at)}`}
            </p>
            {save.isError && <Alert>{save.error instanceof ApiError ? save.error.message : 'Could not save.'}</Alert>}
            {s.configured && (
              <div className="grid gap-2">
                <Button variant="outline" size="sm" className="justify-self-start" onClick={() => test.mutate()} disabled={test.isPending}>
                  {test.isPending ? 'Testing…' : 'Test connection'}
                </Button>
                {test.isError && <Alert>{test.error instanceof ApiError ? test.error.message : 'Test failed.'}</Alert>}
                {test.data && (
                  <ul className="grid gap-1 text-xs" aria-label="Connection test results">
                    {Object.entries(test.data.results).map(([name, result]) => (
                      <li key={name} className="flex items-start gap-2">
                        <Badge variant={result === 'ok' ? 'success' : result === 'switched off' ? 'outline' : 'destructive'}>
                          {result === 'ok' ? 'OK' : result === 'switched off' ? 'Off' : 'Failed'}
                        </Badge>
                        <span>
                          {name}
                          {result !== 'ok' && result !== 'switched off' && <span className="block text-muted-foreground">{result}</span>}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
