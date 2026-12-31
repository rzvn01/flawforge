import { describe, expect, it } from 'vitest'
import { isAny, matchAfter } from './risks'

describe('how the filters of Risk go together', () => {
  it('is all, also for a link that says nothing about it', () => expect([isAny({ kev: 'yes', mine: 'yes' }), isAny({ kev: 'yes', mine: 'yes', match: 'any' }), isAny({ kev: 'yes', mine: 'yes', match: 'all' })]).toEqual([false, true, false]))
  it('needs two of them', () => expect(isAny({ kev: 'yes' })).toBe(false))
  it('forgets the choice when fewer than two are left', () => {
    expect(matchAfter({ kev: 'yes', mine: 'yes', match: 'any' }, false)).toBeUndefined()
    expect(matchAfter({ kev: 'yes', overdue: 'yes', match: 'any' }, true)).toBe('any')
  })
})
