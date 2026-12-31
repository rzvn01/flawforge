import { render, screen } from '@testing-library/react'
import { beforeEach, expect, it } from 'vitest'
import { DataProvider } from '@/queries'
import { summary } from '@/test/data'
import { knowPeople } from '@/words'
import { Decided } from './Decided'
import { NextSteps } from './NextSteps'
import type { Report } from './types'

const accepted: Report['accepted'] = { findings: 1, levels: [0, 0, 1, 0, 0], exploited: 0, others: 0, new: 0 }
beforeEach(() => knowPeople({ ada: 'ada.l@example.org', bob: 'bob.b@example.org' }))

it('names who accepted a risk and who approved it', () => {
  const at = '2026-12-01T10:00:00Z'
  const risk = { cve: 'CVE-2027-1', pkg: 'curl', severity: 'medium' as const, kev: false, applies: 'web', hosts: 1, expires: '2027-01-05', owner: 'Web team', by: { actor: 'ada', name: 'Ada', at, approval: { actor: 'bob', name: 'Bob', at } } }
  render(<DataProvider value={summary()}><Decided accepted={accepted} decisions={{ made: 1, byState: [], risks: [risk], riskCount: 1 }} /></DataProvider>)
  expect(screen.getByText('Medium, curl, Web team, accepted by Ada (ada.l), approved by Bob (bob.b)')).toBeInTheDocument()
})
it('lists what has no severity when that is open or past due', () => {
  const next = (n: number) => ({ kind: 'host', steps: [], open: [n, 0, 0, 0, 2], overdue: [n, 0, 0, 0, 1], lateHosts: 1, lateKinds: { host: 1 }, oldest: 3, topHosts: [] }) as unknown as Report['next']
  const page = (n: number) => <DataProvider value={summary()}><NextSteps next={next(n)} scope={{ kind: 'all', id: '', name: '' }} kinds={{ host: 1 }} accepted={accepted} /></DataProvider>
  const { rerender } = render(page(0))
  expect(screen.queryByText('Unknown')).toBeNull()
  rerender(page(4))
  expect(screen.getByText('Unknown')).toBeInTheDocument()
})
