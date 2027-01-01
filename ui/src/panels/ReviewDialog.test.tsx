import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { ShownProvider } from '@/navigation'
import type { Review } from '@/panels'
import { client, DataProvider } from '@/queries'
import { cve, host, summary } from '@/test/data'
import type { Summary } from '@/types'
import { ReviewDialog } from './ReviewDialog'

vi.mock('@/api')
const found = { count: 2, fingerprint: 'f1', protectedCount: 0, previous: 0 }

beforeEach(() => {
  // jsdom has no layout.
  Element.prototype.scrollIntoView = vi.fn()
})

function open(review: Partial<Review>, data: Partial<Summary> = {}) {
  const hosts = [host('a'), host('b')]
  const content: Review = { kind: 'review', cve: cve(hosts), how: 'selection', hosts, rule: false, ...review }
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary(data)}>
        <ShownProvider value={{ page: 'Vulnerabilities', params: {}, number: 1, rows: 25 }}>
          <ReviewDialog review={content} />
        </ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
  return userEvent.setup()
}

it('shows the impact first and saves with its fingerprint', async () => {
  vi.mocked(api.preview).mockResolvedValue(found)
  vi.mocked(api.decide).mockResolvedValue({ ids: [], waiting: false })
  const user = open({})
  await user.click(screen.getByRole('button', { name: 'Preview impact' }))
  await screen.findByText('All 2 hosts will receive this decision.')
  await user.click(screen.getByRole('button', { name: 'Save decision' }))
  expect(vi.mocked(api.decide).mock.calls[0]?.[0]).toMatchObject({ cve: 'CVE-2027-1', scope: 'selection', hosts: ['a', 'b'], state: 'investigating', owner: 'g-web', expires: '', fingerprint: 'f1' })
})
const one = { count: 1, fingerprint: 'f1', protectedCount: 0, previous: 0 }
it('saves for one new host at the first press, with the fingerprint of the preview', async () => {
  vi.mocked(api.preview).mockResolvedValue(one)
  vi.mocked(api.decide).mockResolvedValue({ ids: [], waiting: false })
  const user = open({ how: 'host', hosts: [host('a')] })
  await user.click(screen.getByRole('button', { name: 'Save decision' }))
  await waitFor(() => expect(api.decide).toHaveBeenCalledOnce())
  expect(vi.mocked(api.decide).mock.calls[0]?.[0]).toMatchObject({ scope: 'host', value: 'a', fingerprint: 'f1' })
})
it('shows the impact for one host when the server knows of an earlier decision', async () => {
  vi.mocked(api.preview).mockResolvedValue({ ...one, previous: 1 })
  vi.mocked(api.decide).mockResolvedValue({ ids: [], waiting: false })
  const user = open({ how: 'host', hosts: [host('a')] })
  await user.click(screen.getByRole('button', { name: 'Save decision' }))
  await screen.findByText('It replaces 1 earlier decision.')
  expect(api.decide).not.toHaveBeenCalled()
  await user.click(screen.getByRole('button', { name: 'Save decision' }))
  await waitFor(() => expect(api.decide).toHaveBeenCalledOnce())
})
it('asks for the preview of one host after saving failed', async () => {
  vi.mocked(api.preview).mockResolvedValue(one)
  vi.mocked(api.decide).mockRejectedValue(Error('Changed meanwhile'))
  const user = open({ how: 'host', hosts: [host('a')] })
  await user.click(screen.getByRole('button', { name: 'Save decision' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Changed meanwhile')
  await user.click(screen.getByRole('button', { name: 'Preview impact' }))
  await screen.findByText('This host will receive this decision.')
  expect(api.decide).toHaveBeenCalledOnce()
})
it.each<[string, Partial<Review>, Partial<Summary>?]>([
  ['a decision', { hosts: [host('a', { state: 'investigating' })] }],
  ['a rule', { hosts: [host('a', { state: 'risk-accepted', rule: true })] }],
  ['a request that waits', { hosts: [host('a', { waiting: { state: 'risk-accepted', by: 'Bob', actor: 'bob', edit: false } })] }],
  ['a decision that lost its hold', { hosts: [host('a', { raised: true })] }],
  ['a need for approval', { hosts: [host('a')], terms: { state: 'risk-accepted' } }, { approval: 'analyst' }],
  ['a key that chose the decision', { hosts: [host('a')], state: 'investigating' }],
  ['somebody who asked for it', { hosts: [host('a')], saved: () => undefined }],
])('keeps the preview for one host with %s', (_, review, data) => {
  open({ how: 'host', ...review }, data)
  expect(screen.getByRole('button', { name: 'Preview impact' })).toBeVisible()
})
it('asks for a new preview after any change', async () => {
  vi.mocked(api.preview).mockResolvedValue(found)
  const user = open({})
  await user.click(screen.getByRole('button', { name: 'Preview impact' }))
  await screen.findByRole('button', { name: 'Save decision' })
  await user.type(screen.getByLabelText('Note (optional)'), 'x')
  expect(screen.getByRole('button', { name: 'Preview impact' })).toBeVisible()
  expect(screen.queryByText(/will receive this decision/)).toBeNull()
})
it('asks for an end date only where the decision ends on one', async () => {
  const user = open({})
  expect(screen.queryByLabelText(/Ends at/)).toBeNull()
  await user.selectOptions(screen.getByLabelText('Decision'), 'Risk accepted')
  expect(screen.getByLabelText<HTMLInputElement>(/Ends at/)).toBeRequired()
  expect(screen.getByLabelText<HTMLInputElement>(/Ends at/).value).toMatch(/^\d{4}-\d\d-\d\d$/)
})
it('offers closed decisions only for a rule', async () => {
  const user = open({ how: 'scope', hosts: [] })
  expect(screen.getByRole('option', { name: 'Investigating' })).toBeEnabled()
  await user.click(screen.getByRole('checkbox'))
  expect(screen.getByRole('option', { name: 'Investigating' })).toBeDisabled()
  expect(screen.getByLabelText('Decision')).toHaveValue('risk-accepted')
})
it('says that a colleague has to approve', async () => {
  vi.mocked(api.preview).mockResolvedValue(found)
  const user = open({}, { approval: 'analyst' })
  await user.selectOptions(screen.getByLabelText('Decision'), 'Risk accepted')
  await user.click(screen.getByRole('button', { name: 'Preview impact' }))
  await screen.findByRole('button', { name: 'Send for approval' })
})
it('keeps the form open and says why when saving fails', async () => {
  vi.mocked(api.preview).mockResolvedValue(found)
  vi.mocked(api.decide).mockRejectedValue(Error('The hosts or their decisions changed meanwhile. Preview again to see what saving does now.'))
  const user = open({})
  await user.click(screen.getByRole('button', { name: 'Preview impact' }))
  await user.click(await screen.findByRole('button', { name: 'Save decision' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('The hosts or their decisions changed meanwhile. Preview again to see what saving does now.')
  expect(screen.getByRole('button', { name: 'Preview impact' })).toBeEnabled()
})
it('works without owner teams: the analyst owns the decision', () => {
  open({}, { owners: [], user: { name: 'Ada', actor: 'ada', edit: true, admin: false } })
  expect(screen.getByLabelText('Owner')).toHaveValue('Ada')
})
it('covers no more than the severity on screen when hosts are selected', async () => {
  vi.mocked(api.preview).mockResolvedValue(found)
  const hosts = [host('a', { severity: 'medium' }), host('b', { severity: 'high' })]
  const user = open({ hosts, cve: cve(hosts) })
  await user.click(screen.getByRole('button', { name: 'Preview impact' }))
  await screen.findByText('All 2 hosts will receive this decision.')
  expect(vi.mocked(api.preview).mock.calls[0]?.[0]).toMatchObject({ scope: 'selection', severity: 'high' })
})
it('covers no more than the severity on screen for a group', async () => {
  vi.mocked(api.preview).mockResolvedValue(found)
  const hosts = [host('a', { severity: 'medium' }), host('b', { severity: 'high' }), host('c', { severity: 'critical', group: 'Kiosks' })]
  const user = open({ how: 'scope', hosts: [], cve: cve(hosts) })
  await user.click(screen.getByRole('button', { name: 'Preview impact' }))
  await screen.findByRole('button', { name: 'Save decision' })
  expect(vi.mocked(api.preview).mock.calls[0]?.[0]).toMatchObject({ scope: 'group', value: 'Web servers', severity: 'high' })
})

const web = 'registry.example.org/shop/web'
const version = (tag: string, change = {}) => host('image:' + web + ':' + tag, { kind: 'image', name: web + ':' + tag, image: { name: web, newest: true, older: false, runs: false }, ...change })
it('decides for any version of an image, but a fix is in one', async () => {
  vi.mocked(api.preview).mockResolvedValue(found)
  const hosts = [version('1'), version('2'), host('a')]
  const user = open({ how: 'host', hosts: hosts.slice(1, 2), cve: cve(hosts) })
  await user.click(screen.getByRole('button', { name: 'Preview impact' }))
  expect(await screen.findByText('All 2 images will receive this decision, and every version that comes later.')).toBeVisible()
  expect(vi.mocked(api.preview).mock.calls[0]?.[0]).toMatchObject({ scope: 'image', value: web, severity: 'critical', future: true })
  await user.selectOptions(screen.getByLabelText('Decision'), 'Marked as fixed')
  await user.click(screen.getByRole('button', { name: 'Save decision' }))
  expect(vi.mocked(api.preview).mock.calls[1]?.[0]).toMatchObject({ scope: 'host', value: 'image:' + web + ':2', state: 'fixed', future: false })
})
it('starts with this version where it has a decision of its own', () => {
  open({ how: 'host', hosts: [version('1', { state: 'investigating' })] })
  expect(screen.getByLabelText(/Applies to/)).toHaveValue('this')
})
it('has no versions to choose for hosts or for several images', () => {
  open({ hosts: [version('1'), host('a')] })
  expect(screen.queryByLabelText(/Applies to/)).toBeNull()
})
