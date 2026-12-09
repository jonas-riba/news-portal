import { describe, expect, it } from 'vitest'
import { dueText } from './vuln'

describe('dueText', () => {
  const today = new Date(2026, 11, 10)
  it('describes overdue, today and future deadlines', () => {
    expect(dueText('2026-12-09', today)).toBe('Overdue 1 day')
    expect(dueText('2026-12-01', today)).toBe('Overdue 9 days')
    expect(dueText('2026-12-10', today)).toBe('Due today')
    expect(dueText('2026-12-11', today)).toBe('Due in 1 day')
    expect(dueText('2026-12-24', today)).toBe('Due in 14 days')
  })
})
