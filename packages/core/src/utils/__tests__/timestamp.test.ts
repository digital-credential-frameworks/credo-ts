import { describe, expect, test } from 'vitest'
import { isDateInFuture, isDateInPast } from '../timestamp'

describe('skewed date checks', () => {
  const now = new Date('2026-01-01T00:00:00Z')
  const at = (seconds: number) => new Date(now.getTime() + seconds * 1000)

  test('isDateInPast allows the skew after now', () => {
    expect(isDateInPast(at(30), { now, skewSeconds: 30 })).toBe(true)
    expect(isDateInPast(at(31), { now, skewSeconds: 30 })).toBe(false)
    expect(isDateInPast(at(1).getTime(), { now, skewSeconds: 0 })).toBe(false)
  })

  test('isDateInFuture allows the skew before now', () => {
    expect(isDateInFuture(at(-30), { now, skewSeconds: 30 })).toBe(true)
    expect(isDateInFuture(at(-31), { now, skewSeconds: 30 })).toBe(false)
    expect(isDateInFuture(at(-1).getTime(), { now, skewSeconds: 0 })).toBe(false)
  })

  test('defaults to a 30 second skew', () => {
    expect(isDateInPast(at(30), { now })).toBe(true)
    expect(isDateInFuture(at(-30), { now })).toBe(true)
  })
})
