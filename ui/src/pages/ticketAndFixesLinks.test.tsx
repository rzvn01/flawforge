import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { Suspense } from 'react'
import { expect, it, vi } from 'vitest'
import * as api from '@/api'
import { ShownProvider } from '@/navigation'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { TicketRow } from '@/types'
import { Tickets } from './Tickets'

vi.mock('@/api', async (original) => ({ ...(await original<typeof api>()), list: vi.fn() }))

it('links a ticket to its update of the right kind', async () => {
  const ticket: TicketRow = { id: '1', cve: '', update: 'openssl', kind: 'image', findings: 2, pkg: 'openssl', title: 't', team: 'all', teamName: 'All teams', actor: 'ana', at: '2026-12-21T10:00:00Z', count: 5, left: 3 }
  vi.mocked(api.list).mockResolvedValue({ total: 1, limit: 25, offset: 0, items: [ticket] })
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary()}>
        <ShownProvider value={{ page: 'Tickets', params: {}, number: 1, rows: 25 }}>
          <Suspense>
            <Tickets />
          </Suspense>
        </ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
  expect(await screen.findByRole('link', { name: 'openssl' })).toHaveAttribute('href', '/plan?step=openssl&kind=image')
})
it('exports the fixes with every filter and the order of their list', () => {
  expect(api.fixesUrl({})).toBe('/api/v1/exports/remediation.csv?days=30')
  expect(api.fixesUrl({ days: '90', change: 'reopened', sort: 'cve', direction: 'asc' })).toBe('/api/v1/exports/remediation.csv?days=90&change=reopened&sort=cve&direction=asc')
})
