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
import { ChangePasswordDialog } from './ChangePasswordDialog'

export const NAV = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/news', label: 'Microsoft News', icon: Newspaper },
  { to: '/security', label: 'Security & Vulnerabilities', icon: ShieldAlert },
  { to: '/patch-tuesday', label: 'Patch Tuesday', icon: CalendarCheck },
  { to: '/cyberattacks', label: 'Cyberattacks', icon: Crosshair },
  { to: '/tenant', label: 'Microsoft 365 Tenant', icon: Building2 },
  { to: '/trends', label: 'Trends', icon: LineChart },
  { to: '/report', label: 'Weekly Report', icon: FileText },
  { to: '/products', label: 'Monitored Products', icon: Boxes },
  { to: '/sources', label: 'Sources', icon: Rss },
  { to: '/collection', label: 'Collection History', icon: History },
  { to: '/settings', label: 'Settings', icon: Settings },
] as const

function NavItems({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <nav className="grid gap-0.5" aria-label="Main navigation">
      {NAV.map((item) => (
        <NavLink
          key={item.to}
          to={item.to}
          end={'end' in item ? item.end : false}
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
        </NavLink>
      ))}
    </nav>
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
  const { user, logout } = useAuth()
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
            Signed in as {user?.display_name || user?.username}
            <div className="text-xs font-normal text-muted-foreground">
              {user?.role === 'admin' ? 'Administrator' : 'Reader (read-only)'}
              {user?.auth_provider === 'entra' && ' · Microsoft account'}
            </div>
          </DropdownMenuLabel>
          <DropdownMenuSeparator />
          {user?.auth_provider !== 'entra' && (
            <DropdownMenuItem onSelect={() => setPwOpen(true)}>
              <KeyRound /> Change password
            </DropdownMenuItem>
          )}
          <DropdownMenuItem onSelect={() => void logout()}>
            <LogOut /> Sign out
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <ChangePasswordDialog open={pwOpen} onOpenChange={setPwOpen} />
    </>
  )
}

export function AppLayout({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false)
  const location = useLocation()
  useEffect(() => setOpen(false), [location.pathname])

  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[16rem_1fr] print:block">
      {/* desktop sidebar */}
      <aside className="no-print sticky top-0 hidden h-dvh flex-col gap-6 border-r bg-card py-5 lg:flex">
        <Brand />
        <div className="flex-1 overflow-y-auto px-3">
          <NavItems />
        </div>
        <div className="px-3">
          <AccountMenu />
        </div>
      </aside>

      {/* mobile top bar + drawer */}
      <header className="no-print sticky top-0 z-30 flex h-14 items-center gap-2 border-b bg-card/95 px-3 backdrop-blur lg:hidden">
        <Button variant="ghost" size="icon" aria-label="Open navigation" onClick={() => setOpen(true)}>
          <Menu />
        </Button>
        <Brand />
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
            <div className="px-3">
              <AccountMenu />
            </div>
          </div>
        </div>
      )}

      <main className="min-w-0">
        <div className="mx-auto grid max-w-6xl gap-6 px-4 py-6 lg:px-8 lg:py-8">{children}</div>
      </main>
    </div>
  )
}
