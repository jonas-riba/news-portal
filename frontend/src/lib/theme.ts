import { useEffect, useSyncExternalStore } from 'react'

/** Colour theme preference; "system" follows the operating system and switches with it. */
export type ThemePreference = 'system' | 'light' | 'dark'

// Same key as public/theme-init.js, which applies the theme before the first paint.
const KEY = 'theme'
const EVENT = 'theme-change'
const MEDIA = '(prefers-color-scheme: dark)'

export function getPreference(): ThemePreference {
  try {
    const v = localStorage.getItem(KEY)
    return v === 'light' || v === 'dark' ? v : 'system'
  } catch {
    return 'system'
  }
}

export function resolveDark(pref: ThemePreference, systemDark: boolean): boolean {
  return pref === 'dark' || (pref === 'system' && systemDark)
}

function systemDark(): boolean {
  return typeof window.matchMedia === 'function' && window.matchMedia(MEDIA).matches
}

export function applyTheme(pref: ThemePreference = getPreference()): void {
  document.documentElement.classList.toggle('dark', resolveDark(pref, systemDark()))
}

export function setPreference(pref: ThemePreference): void {
  try {
    if (pref === 'system') localStorage.removeItem(KEY)
    else localStorage.setItem(KEY, pref)
  } catch {
    /* storage blocked: still apply for this page */
  }
  applyTheme(pref)
  window.dispatchEvent(new Event(EVENT))
}

function subscribe(cb: () => void): () => void {
  window.addEventListener(EVENT, cb)
  window.addEventListener('storage', cb) // another tab changed it
  return () => {
    window.removeEventListener(EVENT, cb)
    window.removeEventListener('storage', cb)
  }
}

/** Current preference; re-renders when it changes (also from another tab). */
export function useThemePreference(): ThemePreference {
  return useSyncExternalStore(subscribe, getPreference, () => 'system')
}

/** Keep the page in step with the preference and, for "system", with the operating system. */
export function useThemeSync(): void {
  const pref = useThemePreference()
  useEffect(() => {
    applyTheme(pref)
    if (pref !== 'system' || typeof window.matchMedia !== 'function') return
    const mq = window.matchMedia(MEDIA)
    const onChange = () => applyTheme('system')
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [pref])
}
