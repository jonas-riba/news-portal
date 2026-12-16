import {
  Boxes,
  Building2,
  CalendarCheck,
  Crosshair,
  FileText,
  History,
  KeyRound,
  LayoutDashboard,
  LineChart,
  LogOut,
  Menu,
  Newspaper,
  Rss,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  UserRound,
  X,
} from 'lucide-react'
import { type ReactNode, useEffect, useState } from 'react'
import { NavLink, useLocation } from 'react-router'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/overlay'
import { useAuth } from '@/lib/auth'
import { cn } from '@/lib/utils'
import { useAttention } from './Attention'
import { ChangePasswordDialog } from './ChangePasswordDialog'
import { SearchPalette } from './SearchPalette'
import { ThemeSwitch } from './ThemeSwitch'

type BadgeKey = 'security' | 'tenant' | 'news'

export const NAV_GROUPS: { label: string; items: { to: string; label: string; icon: typeof Search; end?: boolean; badge?: BadgeKey }[] }[] = [
  {
    label: 'Overview',
    items: [
      { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
      { to: '/trends', label: 'Trends', icon: LineChart },
      { to: '/report', label: 'Weekly Report', icon: FileText },
    ],
  },
  {
    label: 'Intelligence',
    items: [
      { to: '/news', label: 'Microsoft News', icon: Newspaper, badge: 'news' },
      { to: '/security', label: 'Security & Vulnerabilities', icon: ShieldAlert, badge: 'security' },
      { to: '/patch-tuesday', label: 'Patch Tuesday', icon: CalendarCheck },
      { to: '/cyberattacks', label: 'Cyberattacks', icon: Crosshair },
      { to: '/tenant', label: 'Microsoft 365 Tenant', icon: Building2, badge: 'tenant' },
    ],
  },
  {
    label: 'Administration',
    items: [
      { to: '/products', label: 'Monitored Products', icon: Boxes },
      { to: '/sources', label: 'Sources', icon: Rss },
      { to: '/collection', label: 'Collection History', icon: History },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
]
export const NAV = NAV_GROUPS.flatMap((g) => g.items)

/** The tenant page only appears once a Microsoft 365 tenant is connected (MS_* settings). */
function useVisibleNav() {
  const tenantOn = useAttention().data?.tenant_configured ?? false
  const groups = NAV_GROUPS.map((g) => ({ ...g, items: g.items.filter((i) => tenantOn || i.to !== '/tenant') }))
  return { groups, pages: groups.flatMap((g) => g.items) }
}

const BADGE_HINT: Record<BadgeKey, string> = {
  security: 'exploited or overdue vulnerabilities to handle',
  tenant: 'active Microsoft 365 service incidents',
  news: 'important unread articles',
}

function NavItems({ onNavigate }: { onNavigate?: () => void }) {
  const badges = useAttention().data?.badges
  const { groups } = useVisibleNav()
  return (
    <nav className="grid gap-4" aria-label="Main navigation">
      {groups.map((g) => (
        <div key={g.label} className="grid gap-0.5">
          <div className="px-3 pb-1 text-[11px] font-medium tracking-wide text-muted-foreground/80 uppercase">{g.label}</div>
          {g.items.map((item) => {
            const n = item.badge ? (badges?.[item.badge] ?? 0) : 0
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end ?? false}
                onClick={onNavigate}
                className={({ isActive }) =>
                  cn(
                    'flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors',
                    isActive ? 'bg-primary/12 font-medium text-primary' : 'text-muted-foreground hover:bg-accent hover:text-foreground',
                  )
                }
              >
                <item.icon className="size-4 shrink-0" />
                <span className="flex-1">{item.label}</span>
                {n > 0 && item.badge && (
                  <span
                    className={cn(
                      'min-w-5 rounded-full px-1.5 text-center text-[11px] leading-5 font-semibold tabular-nums',
                      item.badge === 'news' ? 'bg-primary/12 text-primary' : 'bg-destructive text-destructive-foreground',
                    )}
                    title={`${n} ${BADGE_HINT[item.badge]}`}
                  >
                    <span className="sr-only">, {n} {BADGE_HINT[item.badge]}</span>
                    <span aria-hidden>{n > 99 ? '99+' : n}</span>
                  </span>
                )}
              </NavLink>
            )
          })}
        </div>
      ))}
    </nav>
  )
}

function SearchButton({ onClick }: { onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="flex w-full items-center gap-2 rounded-md border bg-background px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent"
      aria-label="Search (Ctrl+K)"
    >
      <Search className="size-4" />
      <span className="flex-1 text-left">Search…</span>
      <kbd className="rounded border px-1 text-[10px]">Ctrl K</kbd>
    </button>
  )
}

function Brand() {
  return (
    <div className="flex items-center gap-2.5 px-3">
      <div className="flex size-8 items-center justify-center rounded-md bg-primary/12 text-primary">
        <ShieldCheck className="size-5" />
      </div>
      <div className="leading-tight">
        <div className="text-sm font-semibold">Microsoft Intelligence</div>
        <div className="text-xs text-muted-foreground">Portal</div>
      </div>
    </div>
  )
}

function AccountMenu() {
  const { user, logout, openAccess } = useAuth()
  const [pwOpen, setPwOpen] = useState(false)
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="ghost" size="sm" className="w-full justify-start" aria-label="Account menu">
            <UserRound /> <span className="truncate">{user?.display_name || user?.username}</span>
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start">
          <DropdownMenuLabel>
            {openAccess ? 'Working as' : 'Signed in as'} {user?.display_name || user?.username}
            <div className="text-xs font-normal text-muted-foreground">
              {user?.role === 'admin' ? 'Administrator' : 'Reader (read-only)'}
              {user?.auth_provider === 'entra' && ' · Microsoft account'}
            </div>
            {openAccess && (
              <div className="mt-1 max-w-56 text-xs font-normal text-muted-foreground">
                No sign-in: access is secured by the proxy in front of the portal.
              </div>
            )}
          </DropdownMenuLabel>
          {!openAccess && (
            <>
              <DropdownMenuSeparator />
              {user?.auth_provider !== 'entra' && (
                <DropdownMenuItem onSelect={() => setPwOpen(true)}>
                  <KeyRound /> Change password
                </DropdownMenuItem>
              )}
              <DropdownMenuItem onSelect={() => void logout()}>
                <LogOut /> Sign out
              </DropdownMenuItem>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      <ChangePasswordDialog open={pwOpen} onOpenChange={setPwOpen} />
    </>
  )
}

export function AppLayout({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false)
  const [searchOpen, setSearchOpen] = useState(false)
  const { pages } = useVisibleNav()
  const location = useLocation()
  useEffect(() => setOpen(false), [location.pathname])
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const t = e.target as HTMLElement | null
      const typing = !!t && (t.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName))
      if ((e.key === 'k' || e.key === 'K') && (e.ctrlKey || e.metaKey)) {
        e.preventDefault()
        setSearchOpen((v) => !v)
      } else if (e.key === '/' && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault()
        setSearchOpen(true)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[16rem_1fr] print:block">
      {/* desktop sidebar */}
      <aside className="no-print sticky top-0 hidden h-dvh flex-col gap-6 border-r bg-card py-5 lg:flex">
        <Brand />
        <div className="-mt-2 px-3">
          <SearchButton onClick={() => setSearchOpen(true)} />
        </div>
        <div className="flex-1 overflow-y-auto px-3">
          <NavItems />
        </div>
        <div className="grid gap-2 px-3">
          <ThemeSwitch />
          <AccountMenu />
        </div>
      </aside>

      {/* mobile top bar + drawer */}
      <header className="no-print sticky top-0 z-30 flex h-14 items-center gap-2 border-b bg-card/95 px-3 backdrop-blur lg:hidden">
        <Button variant="ghost" size="icon" aria-label="Open navigation" onClick={() => setOpen(true)}>
          <Menu />
        </Button>
        <Brand />
        <Button variant="ghost" size="icon" className="ml-auto" aria-label="Search" onClick={() => setSearchOpen(true)}>
          <Search />
        </Button>
      </header>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
          <div className="absolute inset-0 bg-black/45" onClick={() => setOpen(false)} />
          <div className="absolute inset-y-0 left-0 flex w-72 max-w-[85%] flex-col gap-6 bg-card py-5 shadow-xl">
            <div className="flex items-center justify-between pr-3">
              <Brand />
              <Button variant="ghost" size="icon" aria-label="Close navigation" onClick={() => setOpen(false)}>
                <X />
              </Button>
            </div>
            <div className="flex-1 overflow-y-auto px-3">
              <NavItems onNavigate={() => setOpen(false)} />
            </div>
            <div className="grid gap-2 px-3">
              <ThemeSwitch />
              <AccountMenu />
            </div>
          </div>
        </div>
      )}

      <SearchPalette open={searchOpen} onOpenChange={setSearchOpen} pages={pages} />
      <main className="min-w-0">
        <div className="mx-auto grid max-w-6xl gap-6 px-4 py-6 lg:px-8 lg:py-8">{children}</div>
      </main>
    </div>
  )
}
