import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import { Suspense } from 'react'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { readAddress, type Params } from '@/address'
import { ShownProvider, where } from '@/navigation'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { Plan as PatchPlan, PlanStep, Tally } from '@/types'
import { Plan } from '../Plan'

vi.mock('@/api', async (original) => ({ ...(await original<typeof api>()), plan: vi.fn(), planHosts: vi.fn() }))

const some: Tally = { findings: 4, critical: 1, exploited: 0, late: 0, pending: 4 }
const step = (key: string, change: Partial<PlanStep> = {}): PlanStep => ({ ...some, key, name: key, fixVersions: { 'Debian 13': '2' }, hosts: 1, cves: 4, first: ['web'], shared: 0, after: some, ...change })
const plan = (steps: PlanStep[], change: Partial<PatchPlan> = {}): PatchPlan => ({
  kind: 'image', kinds: { host: 2, image: 3 }, scanners: ['Trivy'], hosts: 3, all: some, steps, possible: some, updates: steps.length, noFix: { ...some, findings: 0, pending: 0, hosts: 0, scanners: [], packages: [], more: 0 }, unsupported: [], support: [], windows: [], windowNames: [], ...change,
})
/** The page behind a link, with what the server answers for the plan and for one update. */
function open(params: Params, first: PatchPlan, found: PatchPlan) {
  vi.mocked(api.plan).mockImplementation((query) => Promise.resolve(query.update ? found : first))
  where.set({ ...readAddress('/plan'), params, scroll: {} })
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary()}>
        <ShownProvider value={{ page: 'Plan', params, number: 1, rows: 25 }}>
          <Suspense>
            <Plan />
          </Suspense>
        </ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
}
beforeEach(() => {
  client.clear()
  vi.mocked(api.planHosts).mockResolvedValue({ items: [], total: 0, limit: null, offset: 0 })
})

it('shows and opens the update of a link that is not among the first ones', async () => {
  open({ step: 'curl', kind: 'image' }, plan([step('openssl')]), plan([step('curl')]))
  const linked = await screen.findByRole('region', { name: 'Update of the link' })
  expect(within(linked).getByRole('button', { name: 'curl', expanded: true })).toBeInTheDocument()
  expect(document.querySelectorAll('#step-details')).toHaveLength(1)
  expect(api.plan).toHaveBeenCalledWith({ kind: 'image', take: 'all', update: 'curl' })
  expect(api.planHosts).toHaveBeenCalledWith({ kind: 'image', take: 'all', update: 'curl' })
})
it('opens an update of the list in its place, and asks for nothing more', async () => {
  open({ step: 'openssl' }, plan([step('openssl')]), plan([]))
  expect(await screen.findByRole('button', { name: 'openssl', expanded: true })).toBeInTheDocument()
  expect(screen.queryByRole('region', { name: 'Update of the link' })).toBeNull()
  expect(api.plan).toHaveBeenCalledTimes(1)
})
it('finds an update by another of its packages', async () => {
  open({ step: 'libssl3' }, plan([step('openssl', { packages: ['libssl3', 'openssl'] })]), plan([]))
  await screen.findByRole('button', { name: 'openssl' })
  expect(where.get().params.step).toBe('openssl')
})
it('says that the update of a link is no longer listed', async () => {
  open({ step: 'curl', kind: 'image' }, plan([step('openssl')]), plan([]))
  expect(await screen.findByText('The update “curl” is no longer listed: no open finding on these images needs it.')).toBeVisible()
})
it('opens an update that is not among the first ones by another of its packages', async () => {
  open({ step: 'go', kind: 'image' }, plan([step('openssl')]), plan([step('golang', { packages: ['go', 'golang'] })]))
  const linked = await screen.findByRole('region', { name: 'Update of the link' })
  await within(linked).findByRole('button', { name: 'golang' })
  expect(where.get().params.step).toBe('golang')
})
