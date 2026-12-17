import { describe, expect, it } from 'vitest'
import { dayTitle, formatUptime } from './ServiceStatusPage'

describe('service status formatting', () => {
  it('shows uptime with two decimals, never rounding up to 100 %', () => {
    expect(formatUptime(100)).toBe('100 %')
    expect(formatUptime(99.999)).toBe('99.99 %')
    expect(formatUptime(97.5)).toBe('97.50 %')
    expect(formatUptime(null)).toBe('—')
  })

  it('describes a day in words for the bar tooltip', () => {
    const base = { date: '2026-12-16', uptime: 95.833, worst: 'partial_outage' as const, down_minutes: 60, degraded_minutes: 0, maintenance_minutes: 120, unknown_minutes: 5 }
    expect(dayTitle(base)).toBe('2026-12-16: 95.83 % up · outage 60 min · maintenance 2 h · not checked 5 min')
    expect(dayTitle({ ...base, worst: null })).toBe('2026-12-16: not measured')
  })
})
