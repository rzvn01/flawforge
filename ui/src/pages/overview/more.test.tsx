import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { DecisionRow, SavedView, Summary } from '@/types'
import { knowPeople } from '@/words'
import { EndingSoon, ViewList } from './more'
import { TodoList } from './TodoList'

vi.mock('@/api', async (original) => ({ ...(await original<typeof api>()), list: vi.fn(), views: vi.fn() }))

const show = (part: ReactNode, change: Partial<Summary> = {}) =>
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary(change)}>{part}</DataProvider>
    </QueryClientProvider>,
  )
const row = (id: string, change: Partial<DecisionRow> = {}): DecisionRow => ({ id, cve: 'CVE-2027-' + id, state: 'risk-accepted', actor: 'bob', name: 'Bob', at: '2026-12-22T10:00:00Z', expires: '2027-01-05', active: true, waiting: false, editWaiting: false, covered: 1, overdue: 0, unconfirmed: 0, confirmed: false, ...change })
const answer = (all: unknown[]) => vi.mocked(api.list).mockImplementation((_, __, offset, limit) => Promise.resolve({ items: all.slice(offset, offset + limit), total: all.length, limit, offset } as never))

beforeEach(() => {
  client.clear()
  knowPeople({ ada: 'ada.l@example.org', bob: 'bob.b@example.org' })
})

it('finds own decisions behind many of others, with who decided', async () => {
  answer([...Array.from({ length: 700 }, (_, i) => row(String(i))), row('800', { actor: 'ada', name: 'Ada' }), row('801', { ownerGroup: 'g-web' })])
  show(<EndingSoon />)
  expect(await screen.findByRole('link', { name: 'CVE-2027-800' })).toBeInTheDocument()
  expect(screen.getByText('by Ada (ada.l)')).toBeInTheDocument()
  expect(screen.getByText('by Bob (bob.b)')).toBeInTheDocument()
  expect(screen.getAllByRole('row')).toHaveLength(3)
})
it('links a decision for many findings', async () => {
  answer([row('s1', { cve: undefined, actor: 'ada', many: { findings: 1204, cves: 41, hosts: 96, holds: 1204 } })])
  show(<EndingSoon />)
  expect(await screen.findByRole('link', { name: '1,204 findings' })).toHaveAttribute('href', '/decisions/many/s1')
})
it('says when none of them is the own', async () => {
  answer([row('1')])
  show(<EndingSoon />)
  expect(await screen.findByText('None of them ends soon.')).toBeInTheDocument()
})
it('opens from a package what the saved view counts', async () => {
  vi.mocked(api.views).mockResolvedValue({ items: [{ id: 'v', name: 'Images', path: '/packages?scanner=Trivy&kind=image&versions=newest' } as SavedView], total: 1 } as never)
  answer([{ pkg: 'curl', hosts: 1, overdue: 0 }])
  show(<ViewList id="v" />)
  const link = await screen.findByRole('link', { name: 'curl' })
  expect(Object.fromEntries(new URL(link.getAttribute('href') ?? '', 'http://x').searchParams)).toEqual({ scanner: 'Trivy', kind: 'image', versions: 'newest', pkg: 'curl' })
})
it('opens the approvals that it counts', () => {
  show(<TodoList />, { toApprove: 2 })
  expect(screen.getByRole('link', { name: /awaiting your approval/ })).toHaveAttribute('href', '/decisions/approvals?approvable=yes')
})
