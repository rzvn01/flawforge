import { QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { ShownProvider } from '@/navigation'
import { cvePanel } from '@/panels'
import { client, DataProvider } from '@/queries'
import { cve, host, summary } from '@/test/data'
import type { CveDetail } from '@/types'
import { CvePanel } from './CvePanel'

vi.mock('@/api')

beforeEach(() => {
  client.clear()
  // jsdom has no layout and no modal dialogs.
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true
  }
  HTMLDialogElement.prototype.close = function () {
    this.open = false
  }
  Element.prototype.scrollIntoView = vi.fn()
  vi.mocked(api.exportUrl).mockReturnValue('api/v1/exports/vulnerability-hosts.csv')
  vi.mocked(api.cveChanges).mockResolvedValue({ items: [], total: 0, limit: null, offset: 0 })
  vi.mocked(api.comments).mockResolvedValue({ items: [], total: 0, limit: null, offset: 0 })
})

function show(detail: CveDetail, links: string[]) {
  vi.mocked(api.detail).mockResolvedValue(detail)
  vi.mocked(api.cveInfo).mockResolvedValue({ info: { description: 'A flaw.', links }, installed: {} })
  cvePanel.set({ id: detail.id, severity: null, all: true })
  act(() => {
    render(
      <QueryClientProvider client={client}>
        <DataProvider value={summary()}>
          <ShownProvider value={{ page: 'Vulnerabilities', params: {}, number: 1, rows: 25 }}>
            <p>The rest of the page</p>
            <CvePanel />
          </ShownProvider>
        </DataProvider>
      </QueryClientProvider>,
    )
  })
}

it('leaves out links that no browser can open', async () => {
  show(cve([host('a')]), ['https://a:99999/', 'https://', 'https://good.example/x'])
  expect(await screen.findByRole('link', { name: 'good.example' })).toBeInTheDocument()
  expect(document.querySelectorAll('[data-slot="cve-info"] a')).toHaveLength(1)
})
it('keeps an error inside the panel, which can be closed', async () => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  show({ ...cve([]), hosts: null } as never, [])
  expect(await screen.findByRole('heading', { name: 'CVE-2027-1' })).toBeInTheDocument()
  expect(screen.getByText('The rest of the page')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Close' }))
  expect(document.querySelector('#drawer')).toBeNull()
})
