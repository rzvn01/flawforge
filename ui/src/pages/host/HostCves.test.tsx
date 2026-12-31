import { QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { ShownProvider, where } from '@/navigation'
import { dialog } from '@/panels'
import { client, DataProvider } from '@/queries'
import { rowsPerPage } from '@/preferences'
import { useStore } from '@/lib/store'
import { summary } from '@/test/data'
import type { HostDetail, Summary } from '@/types'
import { HostCves } from './HostCves'
import { inOrder } from './cveOrder'

vi.mock('@/api')

type Cve = HostDetail['cves'][number]
const finding = (n: number, change: Partial<Cve> = {}): Cve => ({ id: 'CVE-2027-' + n, pkg: 'openssl', kev: false, severity: 'high', cvss: 7, state: 'needs-review', overdue: false, ...change })
const cves = Array.from({ length: 30 }, (_, i) => finding(i + 1, { epss: { score: i / 100, percentile: 0 }, due: i === 4 ? '2026-01-31' : null }))

function Page({ host }: { host: HostDetail }) {
  const { params, number } = useStore(where)
  return <ShownProvider value={{ page: 'Host', params, number, rows: rowsPerPage.get() }}><HostCves host={host} /></ShownProvider>
}
function show(all = cves, change: Partial<Summary> = {}) {
  where.set({ page: 'Host', params: { id: 'a' }, number: 1, scroll: {} })
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary(change)}>
        <Page host={{ id: 'a', name: 'a', kind: 'host', cves: all } as unknown as HostDetail} />
      </DataProvider>
    </QueryClientProvider>,
  )
}
const ids = () => [...document.querySelectorAll<HTMLElement>('tr[data-cve]')].map((r) => r.dataset.cve)

beforeEach(() => {
  client.clear()
  rowsPerPage.set(25)
  dialog.set(null)
  HTMLElement.prototype.showPopover = vi.fn() // jsdom has no popovers
  vi.mocked(api.hostInstalled).mockResolvedValue({ installed: {} })
})

it('sorts the CVEs of all pages, and the order stays in the address', async () => {
  show()
  const user = userEvent.setup()
  expect(ids()).toHaveLength(25)
  await user.click(screen.getByRole('button', { name: 'EPSS' }))
  expect(ids()[0]).toBe('CVE-2027-30')
  expect(where.get().params).toMatchObject({ id: 'a', sort: 'epss', direction: 'desc' })
  expect(screen.getByRole('columnheader', { name: /EPSS/ })).toHaveAttribute('aria-sort', 'descending')
  await user.click(screen.getByRole('button', { name: 'Due' }))
  expect(ids().slice(0, 2)).toEqual(['CVE-2027-5', 'CVE-2027-1'])
  await user.click(screen.getByRole('button', { name: 'Due' }))
  expect(ids()[0]).toBe('CVE-2027-5')
  await user.click(screen.getByRole('button', { name: 'Due' }))
  expect(where.get().params).toEqual({ id: 'a' })
})
it('shows "Decide on selected" before anything is selected, and says why it does nothing', async () => {
  show()
  const decide = screen.getByRole('button', { name: 'Decide on selected' })
  expect(decide).toBeDisabled()
  expect(decide).toHaveAttribute('title', 'Select CVEs in the list first')
  await userEvent.click(screen.getByRole('checkbox', { name: 'Select CVE-2027-1' }))
  expect(decide).toBeEnabled()
})
it('says when the versions could not be loaded, and tries again', async () => {
  vi.mocked(api.hostInstalled).mockRejectedValueOnce(Error('Database unavailable'))
  show()
  expect(await screen.findByRole('alert')).toHaveTextContent('The installed and fixed versions could not be loaded. Database unavailable')
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
  await waitFor(() => expect(screen.queryByRole('alert')).toBeNull())
})
it('says when only a part of the versions is there, shows that part, and marks no kernel by it', async () => {
  const kernel = { pkg: 'kernel-core', version: '5.14.0-2', fix: null }
  const part = { installed: { 'CVE-2027-1': [kernel] }, kernels: { 'kernel-core 5.14.0-2': 'not-running' as const } }
  vi.mocked(api.hostInstalled).mockResolvedValueOnce({ ...part, partial: true }).mockResolvedValue(part)
  show([finding(1, { pkg: 'kernel-core' })])
  expect(await screen.findByRole('alert')).toHaveTextContent('Some installed and fixed versions could not be loaded. Wazuh does not answer at the moment, or not with everything that it has about this host.')
  expect(screen.getByText('5.14.0-2')).toBeInTheDocument()
  expect(document.querySelector('tr[data-cve]')).not.toHaveTextContent('not the running kernel')
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
  await waitFor(() => expect(screen.queryByRole('alert')).toBeNull())
  expect(document.querySelector('tr[data-cve]')).toHaveTextContent('not the running kernel')
})
it('filters the CVEs of all pages by a column, and what is hidden does not count as selected', async () => {
  show(cves.map((c, i) => (i === 28 ? { ...c, pkg: 'curl' } : c)))
  const user = userEvent.setup()
  await user.click(screen.getByRole('checkbox', { name: 'Select CVE-2027-1' }))
  await user.click(screen.getByRole('button', { name: 'Filter Package' }))
  const box = screen.getByRole('textbox', { name: 'Filter this column', hidden: true })
  fireEvent.change(box, { target: { value: 'curl' } })
  expect(ids()).toEqual(['CVE-2027-29'])
  expect(screen.getByText('1 of 30 rows match the filter.')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Decide on selected' })).toBeDisabled()
  await user.click(screen.getByRole('button', { name: 'Select all 1 matching CVE' }))
  await user.click(screen.getByRole('button', { name: 'Decide on selected' }))
  expect(dialog.get()).toMatchObject({ kind: 'bulk', cves: ['CVE-2027-29'] })
  fireEvent.change(box, { target: { value: 'nothing' } })
  expect(ids()).toEqual([])
  await user.click(document.querySelector('[data-action=clear-columns]') as Element)
  expect(ids()).toHaveLength(25)
})
it.each([['a reader', { user: { ...summary().user, edit: false } }, /not decide/], ['everybody during a pause', { stale: true }, /paused/]] as const)('keeps the selection in sight for %s, with the reason', (_, change, why) => {
  show(cves.slice(0, 3), change)
  for (const el of [screen.getByRole('checkbox', { name: 'Select CVE-2027-1' }), screen.getByRole('checkbox', { name: 'Select all on this page' }), screen.getByRole('button', { name: /^Select all 3/ }), screen.getByRole('button', { name: 'Decide on selected' })]) {
    expect(el).toBeDisabled()
    expect(el.title).toMatch(why)
  }
  expect(screen.getByRole('button', { name: 'Clear selection' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Filter Package' })).toBeEnabled()
})
it('sorts by what a cell means, and what has nothing there comes last', () => {
  const some = [finding(1, { severity: 'low', cvss: 3 }), finding(2, { severity: 'critical', cvss: null }), finding(3, { severity: 'high', cvss: 8.8 }), finding(10, { severity: 'high', cvss: 7 })]
  const installed = { 'CVE-2027-1': [{ pkg: 'a', version: '1.10', fix: null }], 'CVE-2027-3': [{ pkg: 'a', version: '1.9', fix: null }] }
  const order = (sort: string, direction: string) => inOrder(some, { sort, direction }, installed).map((c) => Number(c.id.slice(9)))
  expect(order('severity', 'desc')).toEqual([2, 3, 10, 1])
  expect(order('id', 'desc')).toEqual([10, 3, 2, 1])
  expect(order('installed', 'asc')).toEqual([3, 1, 2, 10])
  expect(order('installed', 'desc')).toEqual([1, 3, 2, 10])
  expect(order('nothing', 'asc')).toEqual([1, 2, 3, 10])
})
