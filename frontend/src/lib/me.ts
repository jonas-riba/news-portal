import { useSyncExternalStore } from 'react'

/**
 * "Your name" — the owner name this browser uses for "Me", "My items" and "assigned to you".
 * The portal has no user accounts, so each browser remembers its own name (set in Settings).
 */
const KEY = 'mip:my-name'
const listeners = new Set<() => void>()

export function getMyName(): string {
  try {
    return (localStorage.getItem(KEY) ?? '').trim()
  } catch {
    return ''
  }
}

export function setMyName(name: string): void {
  const clean = name.split(/\s+/).filter(Boolean).join(' ').slice(0, 100)
  try {
    if (clean) localStorage.setItem(KEY, clean)
    else localStorage.removeItem(KEY)
  } catch {
    // storage blocked: the name just is not remembered
  }
  listeners.forEach((l) => l())
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  const onStorage = (e: StorageEvent) => e.key === KEY && listener()
  window.addEventListener('storage', onStorage)
  return () => {
    listeners.delete(listener)
    window.removeEventListener('storage', onStorage)
  }
}

export function useMyName(): string {
  return useSyncExternalStore(subscribe, getMyName, () => '')
}
