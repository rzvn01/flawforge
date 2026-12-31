import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import { Comments } from './Comments'

vi.mock('@/api')

it('shows where a comment was, without its text', async () => {
  const at = '2026-12-22T10:00:00.000Z'
  vi.mocked(api.comments).mockResolvedValue({ items: [
    { id: '1', actor: 'local:ana', name: 'Ana', at, text: '', own: true, deleted: { at, actor: 'local:root', name: 'Root' } },
    { id: '2', actor: 'local:ana', name: 'Ana', at, text: 'stays', own: true },
  ], total: 2, limit: null, offset: 0 })
  render(<QueryClientProvider client={client}><DataProvider value={summary()}><Comments id="CVE-1" /></DataProvider></QueryClientProvider>)
  expect(await screen.findByText(/^Comment of Ana deleted by Root on /)).toBeInTheDocument()
  expect(screen.getByText('Comments (1)')).toBeInTheDocument()
  expect(screen.getAllByRole('button', { name: 'Delete' })).toHaveLength(1)
})
