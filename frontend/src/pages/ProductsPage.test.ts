import { describe, expect, it } from 'vitest'
import { withVersion } from './ProductsPage'

describe('withVersion', () => {
  it('replaces the version of the same release line and keeps others', () => {
    expect(withVersion('10.0.26100.4652\n10.0.22631.5624', '10.0.26100.7171')).toBe('10.0.22631.5624\n10.0.26100.7171')
    expect(withVersion('', '131.0.6778.108')).toBe('131.0.6778.108')
    expect(withVersion('131.0.6778.86', '132.0.6834.83')).toBe('131.0.6778.86\n132.0.6834.83')
  })
})
