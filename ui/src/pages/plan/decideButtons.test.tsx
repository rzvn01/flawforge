import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Suspense, type ReactNode } from 'react'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { readAddress, type PageName, type Params } from '@/address'
import { ShownProvider, where } from '@/navigation'
import { dialog } from '@/panels'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { Plan, PlanStep, Summary, Tally } from '@/types'
import { Packages } from '../Packages'
import { Choices } from './Choices'
import { AcceptNoFix } from './AcceptNoFix'
import { StepDetails } from './StepDetails'

vi.mock('@/api', async (original) => ({ ...(await original<typeof api>()), list: vi.fn(), planHosts: vi.fn() }))

const tally = (pending: number): Tally => ({ findings: 4, critical: 1, exploited: 0, late: 0, pending })
const step = (pending: number): PlanStep => ({ ...tally(pending), key: 'openssl', name: 'openssl', fixVersions: {}, hosts: 1, cves: 4, first: [], shared: 0, after: tally(0) })
const plan = (pending: number): Plan => ({
  kind: 'host', kinds: { host: 1 }, scanners: ['Wazuh'], hosts: 1, all: tally(pending), steps: [], possible: tally(0), updates: 0, noFix: { ...tally(pending), hosts: 1, scanners: ['Wazuh'], packages: [], more: 0 }, unsupported: [], support: [], windows: [], windowNames: [],
})
function show(page: PageName, part: ReactNode, change: Partial<Summary> = {}, params: Params = {}) {
  where.set({ ...readAddress('/packages'), page, params, scroll: {} })
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary(change)}>
        <ShownProvider value={{ page, params, number: 1, rows: 25 }}>
          <Suspense>{part}</Suspense>
        </ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
}
const reader = { user: { ...summary().user, edit: false } }
const role = 'Your role can view findings, but not decide on them. Ask an analyst or an administrator', paused = 'Decisions about what Wazuh reports are paused until it is read again', nothing = 'No finding awaits review here'
const cases: [number, Partial<Summary>, string | undefined][] = [[4, {}, undefined], [0, {}, nothing], [4, reader, role], [4, { stale: true }, paused]]

beforeEach(() => {
  client.clear()
  dialog.set(null)
  vi.mocked(api.planHosts).mockResolvedValue({ items: [], total: 0, limit: null, offset: 0 })
})
function state(name: string, why: string | undefined) {
  const button = screen.getByRole('button', { name })
  if (why) {
    expect(button).toBeDisabled()
    expect(button).toHaveAttribute('title', why)
  } else expect(button).toBeEnabled()
}

it.each(cases)('keeps the buttons of the updates in sight: %i to decide', (pending, change, why) => {
  show('Plan', <><StepDetails step={step(pending)} query={{}} plan={plan(pending)} /><AcceptNoFix plan={plan(pending)} /></>, change)
  state('Decide', pending ? why : undefined) // it can still be marked as installed
  state('Accept findings without a fix, up to Medium', why)
})
// A decision for many findings knows no such filter, and would cover what the page leaves out.
const cannot = (what: string) => `A decision for many findings cannot be limited to ${what}. Remove this filter first`
it.each<[Params, string]>([
  [{ critical: 'yes' }, cannot('business-critical hosts')],
  [{ window: '2nd Sunday' }, cannot('one maintenance window')],
  [{ system: 'Ubuntu 22.04' }, cannot('one edition and version of an operating system')],
  [{ versions: 'newest' }, cannot('the newest versions of images')],
  [{ group: 'Web servers', critical: 'yes' }, cannot('business-critical hosts')],
])('accepts nothing without a fix that the filters of the updates leave out: %o', (params, why) => {
  show('Plan', <AcceptNoFix plan={plan(4)} />, {}, params)
  state('Accept findings without a fix, up to Medium', why)
})
it('takes the group, the team and the kind of the updates along', async () => {
  show('Plan', <AcceptNoFix plan={{ ...plan(4), kinds: { host: 1, image: 1 } }} />, {}, { group: 'Web servers', team: 'g-web' })
  await userEvent.click(screen.getByRole('button', { name: 'Accept findings without a fix, up to Medium' }))
  expect(dialog.get()).toEqual({ kind: 'many', choice: { noFix: true, group: 'Web servers', team: 'g-web', kind: 'host' } })
})
it('can take away the system of an address, which has no control of its own', () => {
  show('Plan', <Choices plan={plan(4)} />, {}, { system: 'Ubuntu 22.04' })
  state('Reset', undefined)
})
it.each<[Partial<Summary>, string | undefined]>([[{ tickets: 'own' }, undefined], [{ tickets: 'own', ...reader }, 'Only an analyst or an administrator can create tickets'], [{ tickets: 'own', stale: true }, paused], [{ tickets: 'off' }, 'Tickets are turned off in the settings']])('keeps "Create ticket" in sight: %o', (change, why) => {
  show('Plan', <StepDetails step={step(4)} query={{}} plan={plan(4)} />, change)
  state('Create ticket', why)
})
const packages = (pending: number) => vi.mocked(api.list).mockResolvedValue({ total: 1, limit: 25, offset: 0, items: [{ pkg: 'openssl', cves: 4, hosts: 1, pending, critical: 0, kev: 0, overdue: 0, due: null, severity: 'high', scanners: ['Wazuh'], kinds: { host: 1 }, fixVersions: {}, fixed: 0 }] } as never)
it.each(cases)('keeps the buttons of the packages in sight: %i to decide', async (pending, change, why) => {
  packages(pending)
  show('Packages', <Packages />, change)
  await screen.findByRole('link', { name: 'openssl' })
  state('Accept findings of openssl', why)
  state('Accept findings of a package', pending ? why : undefined)
})
const mixed = { scanners: ['Trivy', 'Wazuh'], kinds: { host: 1, image: 2 }, versions: { again: 1 } as Summary['versions'] }
it.each<[Params, string]>([
  [{ scanner: 'Trivy' }, cannot('one scanner')],
  [{ versions: 'newest' }, cannot('the newest versions of images')],
])('accepts nothing of a package that the filters leave out: %o', async (params, why) => {
  packages(4)
  show('Packages', <Packages />, mixed, params)
  await screen.findByRole('link', { name: 'openssl' })
  state('Accept findings of openssl', why)
  state('Accept findings of a package', undefined) // it starts with no package, not with a row
})
it('takes the kind of the packages along', async () => {
  packages(4)
  show('Packages', <Packages />, mixed, { kind: 'image' })
  await userEvent.click(await screen.findByRole('button', { name: 'Accept findings of openssl' }))
  expect(dialog.get()).toEqual({ kind: 'many', choice: { package: 'openssl', kind: 'image' } })
})
it('accepts the findings of a package without leaving the page', async () => {
  packages(4)
  show('Packages', <Packages />)
  await userEvent.click(await screen.findByRole('button', { name: 'Accept findings of openssl' }))
  expect(dialog.get()).toMatchObject({ kind: 'many', choice: { package: 'openssl' } })
  expect(where.get().page).toBe('Packages')
})
