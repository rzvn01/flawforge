import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client, connectionsQuery, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { Connection, Connections as All } from '@/types'
import { Connections, leftText } from './Connections'

vi.mock('@/api')

const text = 'No report has findings of severity low since 2026-12-20. If that is right, confirm it.'
const cluster = { id: 'A', name: 'Cluster', kind: 'trivy-operator', title: 'Trivy Operator', scanner: 'Trivy', configured: false, changed: 0, state: 'ok', running: false, reports: 4, assets: 4, findings: 9, stopped: 0, doubts: [{ sort: 'low', text, images: 4 }] } as Connection

beforeEach(() => {
  client.clear()
  client.setQueryData(connectionsQuery.queryKey, { items: [cluster], kinds: [], editing: { may: true, on: true, ignored: 0 } } as unknown as All)
  vi.mocked(api.confirmDoubt).mockResolvedValue(cluster)
})

const page = (admin: boolean) => (
  <QueryClientProvider client={client}>
    <DataProvider value={summary({ live: true, user: { ...summary().user, admin } })}>
      <Connections admin={admin} />
    </DataProvider>
  </QueryClientProvider>
)

it('lets an administrator confirm that findings are really gone', async () => {
  render(page(true))
  expect(screen.getByText(text, { exact: false })).toBeTruthy()
  await userEvent.setup().click(screen.getByRole('button', { name: /^Confirm for Cluster/ }))
  expect(api.confirmDoubt).toHaveBeenCalledWith('A', 'low')
})
it('shows the question to others with the reason why they cannot answer it', () => {
  render(page(false))
  expect(screen.getByText(text, { exact: false })).toBeTruthy()
  for (const name of [/^Confirm for/, /^Fetch now/, /^Check the connection/, /^Change Cluster/]) {
    expect(screen.getByRole('button', { name })).toBeDisabled()
    expect(screen.getByRole('button', { name }).title).toMatch(/^Only an administrator can/)
  }
})
it('sorts by the time of the last read and not by its text', async () => {
  // As texts, "1 Dec" would stand before "30 Nov" of the same year, and "–" would be a value.
  const at = (id: string, good?: string) => ({ ...cluster, id, name: id, good, doubts: [] }) as Connection
  client.setQueryData(connectionsQuery.queryKey, { items: [at('new', '2026-12-01T10:00:00Z'), at('never'), at('old', '2024-12-30T10:00:00Z')], kinds: [], editing: { may: true, on: true, ignored: 0 } } as unknown as All)
  const { container } = render(page(true))
  const order = () => [...container.querySelectorAll<HTMLElement>('tr[data-connection]')].map((r) => r.dataset.connection)
  await userEvent.click(screen.getByRole('button', { name: 'Last read' }))
  expect(order()).toEqual(['old', 'new', 'never'])
  await userEvent.click(screen.getByRole('button', { name: 'Last read' }))
  expect(order()).toEqual(['new', 'old', 'never'])
})
it('keeps the reading of a paused connection in sight', () => {
  client.setQueryData(connectionsQuery.queryKey, { items: [{ ...cluster, state: 'paused' }], kinds: [], editing: { may: true, on: true, ignored: 0 } } as unknown as All)
  render(page(true))
  expect(screen.getByRole('button', { name: /^Fetch now/ })).toBeDisabled()
  expect(screen.getByRole('button', { name: /^Fetch now/ }).title).toBe('It is paused')
  expect(screen.getByRole('button', { name: 'Change Cluster' })).toBeEnabled()
})
it('shows a further Wazuh server as a connection, and the first one as part of the configuration', () => {
  const first = { ...cluster, id: 'wazuh', name: 'Wazuh', kind: 'wazuh', title: 'Wazuh', scanner: 'Wazuh', configured: true, doubts: [] } as Connection
  const away = { ...first, id: 'B', name: 'Branch office', version: 'Wazuh 5, agents up to 5.0.0', configured: false, state: 'problem', problem: 'Nothing answers there.' } as Connection
  const gone = { ...away, id: 'C', name: 'Old plant', version: undefined, state: 'vanished', problem: undefined } as Connection
  client.setQueryData(connectionsQuery.queryKey, { items: [first, away, gone], kinds: [], editing: { may: true, on: true, ignored: 0 } } as unknown as All)
  render(page(true))
  expect(screen.queryByRole('button', { name: 'Change Wazuh' })).toBeNull()
  expect(screen.getByRole('button', { name: 'Change Branch office' })).toBeTruthy()
  expect(screen.getAllByText('Its findings stay as they were read last. Nothing counts as fixed meanwhile.')).toHaveLength(1)
  expect(screen.getByText(/^Its hosts stay as they were read last\. Remove it here/)).toBeTruthy()
  expect(screen.getByText('Wazuh 5, agents up to 5.0.0.')).toBeTruthy()
  // Reports have a list of assets for each connection; the hosts of Wazuh are none of those.
  expect(screen.queryByRole('link', { name: '4' })).toBeNull()
})
it('says what is gone in the words of the source', () => {
  expect(leftText({ kind: 'trivy-operator', stopped: 1 })).toBe('1 image no longer runs there.')
  expect(leftText({ kind: 'dependency-track', stopped: 2 })).toBe('2 projects are no longer listed there.')
  expect(leftText({ kind: 'harbor', stopped: 1 })).toBe('1 image is no longer listed there.')
})
