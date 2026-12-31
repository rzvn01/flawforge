import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { DecisionSet, SetPreview } from '@/types'
import { ManyDialog } from './ManyDialog'

vi.mock('@/api', async (original) => ({ ...(await original<typeof api>()), previewSet: vi.fn(), saveSet: vi.fn(), list: vi.fn() }))

const list = (change: Partial<SetPreview> = {}): SetPreview => ({
  choice: { package: 'openssl', severity: 'medium' }, text: 'openssl, up to Medium', count: 1204, cves: 41, hosts: 96, bySeverity: [0, 0, 1204, 0, 0], leftOut: [{ why: 'critical', count: 3 }, { why: 'exploited', count: 1 }],
  openThere: 2000, overdue: 212, overdueThen: 812, criticalHosts: 9, kinds: { host: 96 }, noFix: 5, withoutEPSS: 2, top: [{ id: 'CVE-2027-1', severity: 'medium', hosts: 4 }], topHosts: [{ id: '1', name: 'web-1', count: 7 }], expires: '2027-03-01', longest: 90, fingerprint: 'one', ...change,
})
const open = () =>
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary()}>
        <ManyDialog choice={{ package: 'openssl' }} />
      </DataProvider>
    </QueryClientProvider>,
  )

beforeEach(() => {
  client.clear()
  vi.mocked(api.list).mockResolvedValue({ total: 0, items: [], limit: 500, offset: 0 })
})

it('has the number in the button, says what was left out, and sends what was shown', async () => {
  vi.mocked(api.previewSet).mockResolvedValue(list())
  vi.mocked(api.saveSet).mockResolvedValue({ id: 'x', count: 1204, state: 'active' } as DecisionSet)
  const user = userEvent.setup()
  open()
  await user.click(screen.getByRole('button', { name: 'Show the list' }))
  const save = await screen.findByRole('button', { name: 'Accept 1,204 findings' })
  const shown = screen.getByRole('status')
  expect(shown).toHaveTextContent(/^1,204 findings: 41 CVEs on 96 hosts1,204 Medium\. openssl, up to Medium\.Left out, and not accepted: 3 critical, 1 known exploited\./)
  expect(shown).toHaveTextContent('Holds for these 1,204 findings and no others. New findings of openssl await review as always.')
  // Without a reason nothing goes out.
  await user.click(save)
  expect(api.saveSet).not.toHaveBeenCalled()
  await user.type(screen.getByRole('textbox', { name: /Reason/ }), 'Replaced in March')
  await user.click(save)
  expect(vi.mocked(api.saveSet).mock.calls[0]?.[0]).toMatchObject({ package: 'openssl', severity: 'medium', reason: 'Replaced in March', fingerprint: 'one' })
})
it('shows the new list when it changed, and saves only after another click', async () => {
  vi.mocked(api.previewSet).mockResolvedValueOnce(list()).mockResolvedValueOnce(list({ count: 1206, fingerprint: 'two' }))
  vi.mocked(api.saveSet).mockRejectedValueOnce(new api.ConflictError('The list changed since the preview: 2 findings came.'))
  const user = userEvent.setup()
  open()
  await user.click(screen.getByRole('button', { name: 'Show the list' }))
  await user.type(await screen.findByRole('textbox', { name: /Reason/ }), 'x')
  await user.click(screen.getByRole('button', { name: 'Accept 1,204 findings' }))
  await screen.findByRole('button', { name: 'Accept 1,206 findings' })
  expect(screen.getByRole('alert')).toHaveTextContent('2 findings came')
  expect(api.saveSet).toHaveBeenCalledTimes(1)
})
it('has nothing to accept on an empty list', async () => {
  vi.mocked(api.previewSet).mockResolvedValue(list({ count: 0, cves: 0, hosts: 0, bySeverity: [0, 0, 0, 0, 0], top: [], topHosts: [] }))
  const user = userEvent.setup()
  open()
  await user.click(screen.getByRole('button', { name: 'Show the list' }))
  await user.type(await screen.findByRole('textbox', { name: /Reason/ }), 'x')
  await user.click(screen.getByRole('button', { name: 'Nothing to accept' }))
  expect(api.saveSet).not.toHaveBeenCalled()
})
