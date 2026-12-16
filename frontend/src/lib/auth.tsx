import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createContext, type ReactNode, useCallback, useContext, useMemo } from 'react'
import { ApiError, api, type SessionInfo, setCsrfToken, type User } from './api'

interface AuthState {
  user: User | null
  loading: boolean
  /** True when the portal has no sign-in (AUTH_MODE=none): no sign-out, no password. */
  openAccess: boolean
  login: (username: string, password: string) => Promise<void>
  logout: () => Promise<void>
}

const AuthContext = createContext<AuthState | null>(null)
const SESSION_KEY = ['session'] as const

async function fetchSession(): Promise<SessionInfo | null> {
  try {
    const s = await api<SessionInfo>('/api/auth/me')
    setCsrfToken(s.csrf_token)
    return s
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      setCsrfToken(null)
      return null
    }
    throw e
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient()
  const session = useQuery({ queryKey: SESSION_KEY, queryFn: fetchSession, staleTime: 60_000, retry: false })

  const login = useCallback(
    async (username: string, password: string) => {
      const s = await api<SessionInfo>('/api/auth/login', { json: { username, password } })
      setCsrfToken(s.csrf_token)
      qc.setQueryData(SESSION_KEY, s)
    },
    [qc],
  )

  const logout = useCallback(async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' })
    } finally {
      setCsrfToken(null)
      qc.clear()
      qc.setQueryData(SESSION_KEY, null)
    }
  }, [qc])

  const value = useMemo<AuthState>(
    () => ({
      user: session.data?.user ?? null,
      loading: session.isPending,
      openAccess: session.data?.auth_mode === 'none',
      login,
      logout,
    }),
    [session.data, session.isPending, login, logout],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>')
  return ctx
}
