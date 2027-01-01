import { QueryClientProvider, QueryObserver } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client, DataProvider, lookAgain, summaryQuery } from '@/queries'
import { summary } from '@/test/data'
import type { HostDetail, Summary } from '@/types'
import { BulkDialog } from './BulkDialog'

vi.mock('@/api')

beforeEach(() => {
  // jsdom has no layout.
  Element.prototype.scrollIntoView = vi.fn()
  client.clear()
})

const dialog = (data: Summary) => (
  <QueryClientProvider client={client}>
    <DataProvider value={data}>
      <BulkDialog host={{ id: '1', name: 'web-1', kind: 'host', cves: [{ id: 'CVE-2027-1', severity: 'high' }] } as HostDetail} cves={['CVE-2027-1']} />
    </DataProvider>
  </QueryClientProvider>
)

it('saves what was previewed, also when a colleague decided meanwhile', async () => {
  vi.mocked(api.previewBulk).mockResolvedValue({ count: 1, replaced: 0, fingerprint: 'f' })
  vi.mocked(api.decideBulk).mockResolvedValue({ ids: [], waiting: false })
  const user = userEvent.setup()
  const { rerender } = render(dialog(summary({ revision: 7 })))
  await user.click(screen.getByRole('button', { name: 'Preview impact' }))
  await screen.findByRole('button', { name: 'Save 1 decision' })
  rerender(dialog(summary({ revision: 8 })))
  await user.click(screen.getByRole('button', { name: 'Save 1 decision' }))
  expect(vi.mocked(api.decideBulk).mock.calls[0]?.[0]).toMatchObject({ host: '1', revision: 7, severities: ['high'], fingerprint: 'f' })
})
it('keeps the revision of what is on screen when only the figures follow', async () => {
  client.setQueryData(summaryQuery.queryKey, summary({ revision: 7, waiting: 0 }), { updatedAt: Date.now() - 60_000 })
  const leave = new QueryObserver(client, { ...summaryQuery, staleTime: Infinity }).subscribe(() => undefined)
  vi.mocked(api.summary).mockResolvedValue(summary({ revision: 8, waiting: 3 }))
  await lookAgain(false)
  expect(client.getQueryData(summaryQuery.queryKey)).toMatchObject({ revision: 7, waiting: 3 })
  // The next page is read again.
  client.setQueryData(summaryQuery.queryKey, (now) => now, { updatedAt: Date.now() - 60_000 })
  const again = vi.spyOn(client, 'invalidateQueries').mockResolvedValue()
  await lookAgain(true)
  expect(again).toHaveBeenCalled()
  leave()
})
