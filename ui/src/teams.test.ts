import { describe, expect, it } from 'vitest'
import { assign } from './teams'

describe('hosts for a team', () => {
  const rules = [{ match: 'web-1', team: 'a' }, { match: 'web-*', team: 'b' }]
  it('puts the names before every pattern', () => expect(assign(rules, ['web-2', 'db-1'], 'c')).toEqual([{ match: 'web-2', team: 'c' }, { match: 'db-1', team: 'c' }, ...rules]))
  it('moves a host instead of naming it twice', () => expect(assign(rules, ['web-1'], 'c')).toEqual([{ match: 'web-1', team: 'c' }, rules[1]]))
  it('takes a host out and leaves the patterns', () => expect(assign(rules, ['web-1', 'web-9'], '')).toEqual([rules[1]]))
})
