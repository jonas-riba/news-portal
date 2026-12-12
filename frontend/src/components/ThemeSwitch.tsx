import { Monitor, Moon, Sun } from 'lucide-react'
import { type ThemePreference, setPreference, useThemePreference } from '@/lib/theme'
import { cn } from '@/lib/utils'

const OPTIONS: { value: ThemePreference; label: string; icon: typeof Sun }[] = [
  { value: 'system', label: 'System', icon: Monitor },
  { value: 'light', label: 'Light', icon: Sun },
  { value: 'dark', label: 'Dark', icon: Moon },
]

/** System / Light / Dark segmented switch. The choice is kept per browser. */
export function ThemeSwitch({ className }: { className?: string }) {
  const pref = useThemePreference()
  return (
    <div role="radiogroup" aria-label="Colour theme" className={cn('flex rounded-md border bg-background p-0.5', className)}>
      {OPTIONS.map(({ value, label, icon: Icon }) => {
        const on = pref === value
        return (
          <button
            key={value}
            type="button"
            role="radio"
            aria-checked={on}
            title={value === 'system' ? 'Follow the system setting' : `${label} theme`}
            onClick={() => setPreference(value)}
            className={cn(
              'flex flex-1 items-center justify-center gap-1.5 rounded-[calc(var(--radius)-2px)] px-2 py-1 text-xs transition-colors focus-visible:outline-2 focus-visible:outline-ring',
              on ? 'bg-accent font-medium text-accent-foreground shadow-sm' : 'text-muted-foreground hover:text-foreground',
            )}
          >
            <Icon className="size-3.5" aria-hidden />
            {label}
          </button>
        )
      })}
    </div>
  )
}
