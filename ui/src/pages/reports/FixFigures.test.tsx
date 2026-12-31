import { cleanup, render, screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import type { Changes } from '@/types'
import { FixFigures } from './FixFigures'

const none = { fixed: 0, medianDays: null, ontime: null, reopened: 0 }
const changes = (unknown: Changes['bySeverity'][number]): Changes => ({
  days: 30, since: '2027-01-01', fixed: unknown.fixed, reopened: unknown.reopened, cameBack: 0, unproven: 0, medianDays: null, ontime: null, bySeverity: [unknown, none, none, none, none], perDay: [],
})
const severities = () => screen.getAllByRole('row').slice(1).map((row) => row.querySelector('td')?.textContent)

it('rounds an exact half up, like the mails', () => {
  const some = { ...none, fixed: 200, ontime: 29 / 200 }
  render(<FixFigures changes={{ ...changes(some), ontime: some.ontime }} />)
  expect(screen.getAllByText('15%')).toHaveLength(2)
  expect(screen.queryByText('14%')).toBeNull()
  cleanup()
})

it('lists the severity Unknown only when something of it was fixed or came back, so that the rows add up', () => {
  const known = ['Critical', 'High', 'Medium', 'Low']
  render(<FixFigures changes={changes(none)} />)
  expect(severities()).toEqual(known)
  for (const some of [{ ...none, fixed: 2 }, { ...none, reopened: 1 }]) {
    cleanup()
    render(<FixFigures changes={changes(some)} />)
    expect(severities()).toEqual([...known, 'Unknown'])
  }
})

it('says beside the number of fixes what it leaves out, and nothing when that is nothing', () => {
  render(<FixFigures changes={{ ...changes(none), cameBack: 1204, unproven: 3 }} />)
  expect(screen.getByText('findings in 30 days. Not counted: 1,204 found again later, 3 without a record of what was seen')).toBeVisible()
  cleanup()
  render(<FixFigures changes={{ ...changes(none), cameBack: 2 }} />)
  expect(screen.getByText('findings in 30 days. Not counted: 2 found again later')).toBeVisible()
  cleanup()
  render(<FixFigures changes={changes(none)} />)
  expect(screen.getByText('findings in 30 days')).toBeVisible()
})
