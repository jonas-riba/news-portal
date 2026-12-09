import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Sparkles } from 'lucide-react'
import { Switch } from '@/components/common'
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ApiError, api, type AiState } from '@/lib/api'

export function AiCard() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['ai'], queryFn: () => api<AiState>('/api/ai') })
  const save = useMutation({
    mutationFn: (news_summaries: boolean) => api<AiState>('/api/ai', { method: 'PUT', json: { news_summaries } }),
    onSuccess: (d) => qc.setQueryData(['ai'], d),
  })
  const s = q.data
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Sparkles className="size-4 text-muted-foreground" /> AI summaries of news
        </CardTitle>
        <CardDescription>
          Optional. Claude (Anthropic) writes a 2–3 sentence summary of new important Microsoft news. Only the public article text is sent —
          never vulnerabilities, your products, triage notes or tenant data. Summaries are labelled “AI summary”.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3 text-sm">
        {q.isError && <Alert>{(q.error as Error).message}</Alert>}
        {s && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              {s.configured ? <Badge variant="success">API key set</Badge> : <Badge variant="outline">ANTHROPIC_API_KEY not set</Badge>}
              <span className="font-mono text-xs text-muted-foreground">{s.model}</span>
            </div>
            <label className="flex items-center gap-2">
              <Switch
                label="Summarise important news with Claude"
                checked={s.news_summaries}
                disabled={!s.configured || save.isPending}
                onChange={(v) => save.mutate(v)}
              />
              Summarise important news with Claude
            </label>
            <p className="text-xs text-muted-foreground">
              {s.configured
                ? `Up to ${s.per_run} articles per collection run (AI_SUMMARIES_PER_RUN), billed to your Anthropic account. ${s.summarised} summaries so far.`
                : 'Set ANTHROPIC_API_KEY in the server’s .env and restart to enable this option.'}
            </p>
            {save.isError && <Alert>{save.error instanceof ApiError ? save.error.message : 'Could not save.'}</Alert>}
          </>
        )}
      </CardContent>
    </Card>
  )
}
