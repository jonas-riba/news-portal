import { describe, expect, it } from 'vitest'
import { niceTicks } from './charts'
import { viewQuery } from './SavedViews'

describe('niceTicks', () => {
  it('covers the maximum with round steps', () => {
    expect(niceTicks(7)).toEqual([0, 2, 4, 6, 8])
    expect(niceTicks(100)).toEqual([0, 25, 50, 75, 100])
    expect(niceTicks(1234).at(-1)).toBeGreaterThanOrEqual(1234)
  })
  it('never produces fractional ticks for small counts', () => {
    expect(niceTicks(1)).toEqual([0, 1])
    expect(niceTicks(3)).toEqual([0, 1, 2, 3])
    expect(niceTicks(10)).toEqual([0, 5, 10])
  })
  it('handles empty data', () => {
    expect(niceTicks(0)).toEqual([0, 1])
    expect(niceTicks(Number.NaN)).toEqual([0, 1])
  })
})

describe('viewQuery', () => {
  it('drops paging and sorts keys so equal filters compare equal', () => {
    expect(viewQuery(new URLSearchParams('sev=high&page=3&q=teams'))).toBe('q=teams&sev=high')
    expect(viewQuery(new URLSearchParams('q=teams&sev=high'))).toBe('q=teams&sev=high')
    expect(viewQuery(new URLSearchParams('page=2'))).toBe('')
    expect(viewQuery(new URLSearchParams('exploited=true&cve=CVE-2026-1&item=4'))).toBe('exploited=true')
  })
})
