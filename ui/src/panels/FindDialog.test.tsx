import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import { FindDialog } from './FindDialog'

vi.mock('@/api')

it('looks in every list and leads to each of them', async () => {
  const found: Record<string, unknown[]> = { vulnerabilities: [], hosts: [{ id: '7', name: 'web-1', os: 'Debian 12' }], packages: [{ pkg: 'webkit', cves: 3 }] }
  vi.mocked(api.list).mockImplementation((kind) => Promise.resolve({ items: found[kind] ?? [], total: (found[kind] ?? []).length, limit: 5, offset: 0 }) as never)
  render(<QueryClientProvider client={client}><DataProvider value={summary()}><FindDialog /></DataProvider></QueryClientProvider>)
  expect(api.list).not.toHaveBeenCalled()
  await userEvent.type(screen.getByRole('searchbox'), 'web')
  expect(await screen.findByRole('link', { name: /web-1/ })).toHaveAttribute('href', '/hosts/7')
  expect(screen.getByRole('link', { name: /webkit/ })).toHaveAttribute('href', '/vulnerabilities?pkg=webkit')
  expect(screen.queryByRole('region', { name: 'Vulnerabilities' })).toBeNull()
})
