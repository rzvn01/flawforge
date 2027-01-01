import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { ShownProvider, where } from '@/navigation'
import { readAddress } from '@/address'
import { ArrangeBar } from '@/pages/overview/Arrange'
import { Appearance } from '@/pages/Appearance'
import { FeedUpload } from '@/pages/about/FeedUpload'
import { Vulnerabilities } from '@/pages/Vulnerabilities'
import { TakeButton } from '@/parts/TakenMark'
import { client, DataProvider, listQuery, syncQuery } from '@/queries'
import { summary } from '@/test/data'
import type { CveRow, Summary } from '@/types'
import { SavedViews } from './SavedViews'
import { Shell } from './Shell'
import { UserMenu } from './UserMenu'

vi.mock('@/api')

beforeEach(() => {
  client.clear()
  vi.mocked(api.exportUrl).mockReturnValue('/api/v1/exports/findings.csv')
  vi.mocked(api.views).mockResolvedValue({ items: [], total: 0, limit: null, offset: 0, startPage: null })
  globalThis.matchMedia = vi.fn().mockReturnValue({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() })
})
function show(part: ReactNode, change: Partial<Summary> = {}, address = '/overview') {
  where.set({ ...readAddress(address), scroll: {} })
  const { page, params } = where.get()
  const data = summary(change)
  client.setQueryData(syncQuery.queryKey, data.sync)
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={data}>
        <ShownProvider value={{ page, params, number: 1, rows: 25 }}>{part}</ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
}
const reader = { ...summary().user, edit: false }
function off(name: string | RegExp, why: string | RegExp) {
  const button = screen.getByRole('button', { name })
  expect(button).toBeDisabled()
  expect(button.title).toMatch(why)
}

it('has "Sync" for everybody and says who may use it', () => {
  show(<Shell />, { user: reader })
  off('Sync', 'Only an analyst or an administrator can start a read')
  expect(screen.getByText('Read only')).toBeInTheDocument()
})
it('has "Sync" also where nothing is connected', () => {
  show(<Shell />, { wazuh: false, sync: { ...summary().sync, wazuh: false, connections: 0 } })
  off('Sync', 'Nothing is connected that could be read')
})
it('reads a Wazuh server that was added on the page', () => {
  show(<Shell />, { wazuh: true, sync: { ...summary().sync, wazuh: false, connections: 1, synced: new Date().toISOString() } })
  expect(screen.getByRole('button', { name: 'Sync' })).toBeEnabled()
  expect(screen.getByText(/^Synced/)).toBeInTheDocument()
})
it('has "Save this view" on every page', () => {
  show(<SavedViews />)
  off('Save this view', 'Only a page with a list can be saved as a view')
})
it('saves a list as a view', () => {
  show(<SavedViews />, {}, '/hosts')
  expect(screen.getByRole('button', { name: 'Save this view' })).toBeEnabled()
})
it('keeps the hosts of a role in the menu of the demo for an administrator', async () => {
  show(<UserMenu short={false} />, { user: { ...summary().user, admin: true } })
  await userEvent.setup().click(screen.getByRole('button', { name: /^Your account/ }))
  expect(screen.getByRole('menuitemradio', { name: 'Own teams only' })).toHaveAttribute('aria-disabled', 'true')
})
it('shows who has a finding to people who cannot take it', () => {
  const row = { id: 'CVE-2027-1', total: 1, allHosts: 1, taken: { hosts: 1, mine: 0, names: ['Dana Kim'] } } as unknown as CveRow
  show(<TakeButton row={row} />, { user: reader })
  off(/^Assigned to Dana Kim/, /Only analysts can assign findings to themselves$/)
  expect(screen.getByText('DK')).toBeInTheDocument()
})
it('has the ways back to the usual list in sight before anything is changed', () => {
  vi.mocked(api.listUrl).mockReturnValue('api/v1/exports/vulnerabilities.csv')
  client.setQueryData(listQuery('vulnerabilities', { params: {}, number: 1, rows: 25 }).queryKey, { total: 0, items: [], findings: 0, limit: 25, offset: 0, number: 1 })
  show(<Vulnerabilities />, {}, '/vulnerabilities')
  off('Priority order', 'The list is in priority order')
  off('Reset', 'No filter is set')
})
it('has the defaults of the look and of the overview in sight', () => {
  show(<><Appearance /><ArrangeBar blocks={[]} arrangement={{ add: vi.fn(), said: '' } as never} /></>)
  for (const button of screen.getAllByRole('button', { name: 'Use the default' })) {
    expect(button).toBeDisabled()
    expect(button.title).toBe('You use the default')
  }
  off('Set as default', /^Only an administrator can/)
})
it('says who uploads the lists of exploited CVEs', () => {
  show(<FeedUpload lists="cisa" links={{ kev: '#', eu: '#', epss: '#', euPage: '#' }} why="Only an administrator can upload the lists" />)
  off('Upload files', /^Only an administrator/)
})
