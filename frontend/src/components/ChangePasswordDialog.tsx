import { type FormEvent, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Alert } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/form'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/overlay'
import { ApiError, api } from '@/lib/api'

export function ChangePasswordDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)

  function reset(o: boolean) {
    if (!o) {
      setCurrent('')
      setNext('')
      setRepeat('')
      setError(null)
      setDone(false)
    }
    onOpenChange(o)
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (next !== repeat) {
      setError('The new passwords do not match.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      await api('/api/auth/password', { json: { current_password: current, new_password: next } })
      setDone(true)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not change the password.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={reset}>
      <DialogContent>
        <div className="grid gap-1">
          <DialogTitle>Change password</DialogTitle>
          <DialogDescription>At least 12 characters. Other signed-in devices will be signed out.</DialogDescription>
        </div>
        {done ? (
          <div className="grid gap-4">
            <Alert variant="info">Your password was changed.</Alert>
            <Button onClick={() => reset(false)}>Close</Button>
          </div>
        ) : (
          <form onSubmit={onSubmit} className="grid gap-4">
            {error && <Alert>{error}</Alert>}
            <div className="grid gap-2">
              <Label htmlFor="pw-current">Current password</Label>
              <Input id="pw-current" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="pw-new">New password</Label>
              <Input id="pw-new" type="password" autoComplete="new-password" minLength={12} value={next} onChange={(e) => setNext(e.target.value)} />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="pw-repeat">Repeat new password</Label>
              <Input id="pw-repeat" type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} />
            </div>
            <Button type="submit" disabled={busy || !current || next.length < 12 || !repeat}>
              {busy ? 'Saving…' : 'Change password'}
            </Button>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
