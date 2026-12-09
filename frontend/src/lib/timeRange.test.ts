import { describe, expect, it } from 'vitest'
import { periodTick, periodTitle } from '@/components/charts'
import { presetDates, rangeText, resolveRange, withRange } from './timeRange'

const today = new Date(2026, 1, 15) // 15 Feb 2026

describe('presetDates', () => {
  it('counts "last N days" including today', () => {
    expect(presetDates('7d', today)).toEqual({ from: '2026-02-09', to: '2026-02-15' })
    expect(presetDates('30d', today)).toEqual({ from: '2026-01-17', to: '2026-02-15' })
  })
  it('handles calendar months, quarters and years across year ends', () => {
    expect(presetDates('this-month', today)).toEqual({ from: '2026-02-01', to: '2026-02-15' })
    expect(presetDates('last-month', today)).toEqual({ from: '2026-01-01', to: '2026-01-31' })
    expect(presetDates('this-quarter', today)).toEqual({ from: '2026-01-01', to: '2026-02-15' })
    expect(presetDates('last-quarter', today)).toEqual({ from: '2025-10-01', to: '2025-12-31' })
    expect(presetDates('last-month', new Date(2026, 0, 10))).toEqual({ from: '2025-12-01', to: '2025-12-31' })
    expect(presetDates('this-year', today)).toEqual({ from: '2026-01-01', to: '2026-02-15' })
    expect(presetDates('last-year', today)).toEqual({ from: '2025-01-01', to: '2025-12-31' })
  })
})

describe('resolveRange', () => {
  it('prefers a preset, then explicit dates, then the default', () => {
    expect(resolveRange(new URLSearchParams('range=last-month'), 'date_from', 'date_to', null, today)).toMatchObject({
      preset: 'last-month',
      from: '2026-01-01',
    })
    expect(resolveRange(new URLSearchParams('date_from=2026-01-05'), 'date_from', 'date_to', '90d', today)).toEqual({
      preset: null,
      from: '2026-01-05',
      to: null,
    })
    expect(resolveRange(new URLSearchParams(''), 'from', 'to', '7d', today).preset).toBe('7d')
    expect(resolveRange(new URLSearchParams('range=all'), 'from', 'to', '7d', today)).toEqual({ preset: null, from: null, to: null })
  })
  it('turns a preset into concrete API dates and drops the range parameter', () => {
    const q = withRange(new URLSearchParams('q=teams&range=7d'))
    expect(q.get('range')).toBeNull()
    expect(q.get('q')).toBe('teams')
    expect(q.get('date_from')).toMatch(/^\d{4}-\d{2}-\d{2}$/)
    expect(withRange(new URLSearchParams('range=custom&published_from=2026-01-01'), 'published_from', 'published_to').toString()).toBe(
      'published_from=2026-01-01',
    )
  })
})

describe('labels', () => {
  it('describes time frames and periods', () => {
    expect(rangeText({ from: '2026-11-01', to: '2026-11-30' })).toBe('1 Nov 2026 – 30 Nov 2026')
    expect(rangeText({ from: null, to: null })).toBe('any time')
    expect(periodTick('2026-12-07', 'week')).toBe('12-07')
    expect(periodTitle('2026-12-07', 'week')).toBe('Week of 2026-12-07')
    expect(periodTitle('2026-03-01', 'month')).toBe('March 2026')
  })
})
