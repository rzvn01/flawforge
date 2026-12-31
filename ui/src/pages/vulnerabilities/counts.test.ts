import { expect, it } from 'vitest'
import { summary } from '@/test/data'
import { countsOf } from './counts'

const risk = { overdue: 5, kev: 1, mine: 2, unconfirmed: 4, unreported: 9, unlisted: 3, fixable: 6, taken: 0, noFix: {} }

it('has the figures that the server counts with the other filters, not those of the fleet', () => {
  const fleet = summary({ unconfirmed: 40, unreported: 90, unlisted: 30, overdue: 50 })
  for (const params of [{}, { state: 'open', group: 'Web servers' }, { unconfirmed: 'yes' }, { unreported: 'yes', severity: 'high' }]) {
    expect(countsOf(fleet, params, { risk })).toMatchObject({ overdue: 5, mine: 2, unconfirmed: 4, unreported: 9, unlisted: 3 })
  }
})
it('knows no exploited CVEs while their list is not loaded', () => {
  const { feeds } = summary()
  expect(countsOf(summary({ feeds: { ...feeds, loaded: false } }), {}, { risk }).kev).toBeNull()
  expect(countsOf(summary({ feeds: { ...feeds, loaded: true } }), {}, { risk }).kev).toBe(1)
})
it('counts a status in the chosen severities only', () => {
  const scope = [[1, 2, 3, 4, 5], ...Array.from({ length: 8 }, () => [0, 0, 0, 0, 0])]
  expect(countsOf(summary(), {}, { risk, scope }).states[0]).toBe(15)
  expect(countsOf(summary(), { severity: 'high,unknown' }, { risk, scope }).states[0]).toBe(5)
})
