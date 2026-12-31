import { expect, it } from 'vitest'
import { keepTicks } from './useTicks'

it('keeps the ticks of rows that are as they were', () => {
  const before = [{ id: 'a', state: 'needs-review' }, { id: 'b', state: 'needs-review' }, { id: 'c', state: 'needs-review' }]
  const now = [{ id: 'c', state: 'needs-review' }, { id: 'a', state: 'investigating' }]
  expect([...keepTicks(new Set(['a', 'b', 'c']), before, now)]).toEqual(['c'])
})
