import { afterEach, describe, expect, it } from 'vitest'
import { getPreference, resolveDark, setPreference } from './theme'

afterEach(() => {
  localStorage.clear()
  document.documentElement.classList.remove('dark')
})

describe('theme', () => {
  it('resolves the preference against the system setting', () => {
    expect(resolveDark('dark', false)).toBe(true)
    expect(resolveDark('light', true)).toBe(false)
    expect(resolveDark('system', true)).toBe(true)
    expect(resolveDark('system', false)).toBe(false)
  })

  it('stores the choice and switches the class on <html>', () => {
    setPreference('dark')
    expect(getPreference()).toBe('dark')
    expect(document.documentElement.classList.contains('dark')).toBe(true)
    setPreference('light')
    expect(document.documentElement.classList.contains('dark')).toBe(false)
    setPreference('system') // jsdom: no dark system preference
    expect(localStorage.getItem('theme')).toBeNull()
    expect(getPreference()).toBe('system')
  })

  it('ignores unknown stored values', () => {
    localStorage.setItem('theme', 'purple')
    expect(getPreference()).toBe('system')
  })
})
