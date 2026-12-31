import { expect, it } from 'vitest'
import { changeTo } from './change'

it('takes away what no longer belongs to the filters', () => {
  expect(changeTo({ team: 'g-ot' }, 'mine', 'yes')).toEqual({ mine: 'yes', team: undefined, match: undefined })
  expect(changeTo({ kev: 'yes', overdue: 'yes', match: 'all' }, 'overdue', '')).toEqual({ overdue: '', match: undefined })
  expect(changeTo({ kev: 'yes', overdue: 'yes', match: 'all' }, 'mine', 'yes')).toMatchObject({ match: 'all' })
  expect(changeTo({ kev: 'yes', team: 'g-ot' }, 'fix', 'no')).toEqual({ fix: 'no' })
})
