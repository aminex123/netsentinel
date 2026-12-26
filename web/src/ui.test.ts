import { describe, expect, it } from 'vitest'
import { formatBytes, formatTime } from './components/ui'

describe('UI formatting helpers', () => {
  it('formats byte sizes accurately', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(2048)).toBe('2.0 KB')
    expect(formatBytes(1024 * 1024)).toBe('1.0 MB')
  })

  it('handles missing timestamps cleanly', () => {
    expect(formatTime(undefined)).toBe('—')
    expect(formatTime('')).toBe('—')
    expect(formatTime('not-a-date')).toBe('not-a-date')
  })
})
