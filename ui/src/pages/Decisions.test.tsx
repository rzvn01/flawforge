import { QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Suspense, type ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { useStore } from '@/lib/store'
import { ShownProvider, where } from '@/navigation'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { DecisionRow, DecisionSet, ExceptionRequest, Summary } from '@/types'
import { knowPeople } from '@/words'
import { readAddress } from '@/address'
import { Decisions } from './Decisions'
import { Many } from './Many'
import { Requests } from './Requests'

vi.mock('@/api', async (original) => ({ ...(await original<typeof api>()), list: vi.fn(), sets: vi.fn(), set: vi.fn(), requests: vi.fn() }))

const paused = /paused until it is read again/
const reader = { ...summary().user, edit: false }
const Shown = ({ children }: { children: ReactNode }) => <ShownProvider value={{ ...useStore(where), rows: 25 }}>{children}</ShownProvider>
async function open(address: string, page: ReactNode, change: Partial<Summary> = {}) {
  where.set({ ...readAddress(address), scroll: {} })
  await act(async () => {
    render(
      <QueryClientProvider client={client}>
        <DataProvider value={summary(change)}>
          <Shown>
            <Suspense>{page}</Suspense>
          </Shown>
        </DataProvider>
      </QueryClientProvider>,
    )
    await Promise.resolve()
  })
}
const page = <Row,>(items: Row[]) => ({ items, total: items.length, limit: 25, offset: 0 })
const row = (id: string, change: Partial<DecisionRow> = {}): DecisionRow => ({ id, cve: 'CVE-2027-' + id, scope: 'all', value: '*', state: 'risk-accepted', actor: 'bob', name: 'Bob', at: '2025-12-22T10:00:00Z', active: true, waiting: false, editWaiting: false, covered: 1, overdue: 0, unconfirmed: 0, confirmed: false, ...change })
const show = (...rows: DecisionRow[]) => vi.mocked(api.list).mockResolvedValue(page(rows))

beforeEach(() => {
  client.clear()
  knowPeople({ ada: 'ada.l@example.org', bob: 'bob.b@example.org' })
})

describe('decisions', () => {
  it('keep the row actions in sight for readers and during a pause, and say why they are off', async () => {
    show(row('1'))
    await open('/decisions', <Decisions />, { user: reader })
    for (const name of ['Edit', 'Revoke']) {
      expect(await screen.findByRole('button', { name })).toBeDisabled()
      expect(screen.getByRole('button', { name }).title).toMatch(/not decide/)
    }
  })
  it.each([['/decisions', ['Read a VEX file', 'Review a CVE']], ['/decisions/rules', ['Select CVE for rule']]] as const)('keep the buttons above the list in sight: %s', async (address, names) => {
    show(row('1'))
    await open(address, <Decisions />, { user: reader })
    for (const name of names) {
      expect(await screen.findByRole('button', { name })).toBeDisabled()
      expect(screen.getByRole('button', { name }).title).toMatch(/not decide/)
    }
  })
  it('let a team analyst review a CVE, but not make rules', async () => {
    const user = { ...reader, teamReader: true, teamDecides: true }
    show(row('1'))
    await open('/decisions', <Decisions />, { user })
    expect(await screen.findByRole('link', { name: 'Review a CVE' })).toHaveAttribute('href', '/vulnerabilities')
    expect(screen.getByRole('button', { name: 'Read a VEX file' }).title).toMatch(/one by one/)
  })
  it('say that an edit waits', async () => {
    show(row('1', { editWaiting: true, expires: '2027-01-05' }))
    await open('/decisions/expiring', <Decisions />)
    for (const name of ['Edit', 'Extend']) {
      expect(await screen.findByRole('button', { name })).toBeDisabled()
      expect(screen.getByRole('button', { name }).title).toBe('An edit of this decision is awaiting approval')
    }
    expect(screen.getByRole('button', { name: 'Revoke' })).toBeEnabled()
  })
  it('say to who asked that somebody else has to approve', async () => {
    show(row('1', { active: false, waiting: true, own: true, mayApprove: false }))
    await open('/decisions/approvals', <Decisions />)
    expect(await screen.findByRole('button', { name: 'Approve' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Approve' }).title).toBe('Another person has to approve it')
    expect(screen.getByRole('button', { name: 'Withdraw' })).toBeEnabled()
  })
  it('keep the way to the own findings and to all decisions in sight', async () => {
    show(row('1'))
    await open('/decisions/my-teams', <Decisions />, { myHosts: 0 })
    expect(await screen.findByRole('button', { name: /^Findings on our/ })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Show all decisions of my teams' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Reset' })).toBeDisabled()
  })
  it('name the audit trail to people with own teams only, and say why it is not for them', async () => {
    show(row('1'))
    await open('/decisions', <Decisions />, { user: { ...reader, teamReader: true } })
    await userEvent.setup().click(await screen.findByRole('button', { name: 'More exports' }))
    expect(screen.getByRole('menuitem', { name: /^Full audit trail \(CSV\).*hosts of other teams/ })).toHaveAttribute('aria-disabled', 'true')
    expect(screen.getByRole('menuitem', { name: /^VEX, OpenVEX/ })).not.toHaveAttribute('aria-disabled')
  })
  it('have them off during a pause', async () => {
    show(row('1', { active: false, waiting: true, mayApprove: true }))
    await open('/decisions/approvals', <Decisions />, { stale: true, toApprove: 1 })
    for (const name of ['Approve', 'Reject', 'Approve all shown']) {
      expect(await screen.findByRole('button', { name })).toBeDisabled()
      expect(screen.getByRole('button', { name }).title).toMatch(paused)
    }
  })
  it('have them on for who decides', async () => {
    show(row('1', { active: false, waiting: true, mayApprove: true }), row('2', { active: false, waiting: true, mayApprove: true, outdated: true }))
    await open('/decisions/approvals', <Decisions />, { toApprove: 1 })
    await screen.findByRole('button', { name: 'Approve all shown' })
    expect(screen.getByRole('button', { name: 'Approve all shown' })).toBeEnabled()
    expect(screen.getAllByRole('button', { name: 'Approve' }).map((b) => (b as HTMLButtonElement).disabled)).toEqual([false, true])
    expect(screen.getAllByRole('button', { name: 'Reject' }).map((b) => (b as HTMLButtonElement).disabled)).toEqual([false, false])
  })
  it('keep "Approve all shown" in sight when there is nothing to approve', async () => {
    show()
    await open('/decisions/approvals', <Decisions />)
    expect(await screen.findByRole('button', { name: 'Approve all shown' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Approve all shown' }).title).toBe('Nothing is awaiting your approval')
  })
  it('say the year in which they were saved', async () => {
    show(row('1'))
    await open('/decisions', <Decisions />)
    expect((await screen.findByText('Bob (bob.b)')).textContent).toMatch(/22 Dec 2025.*22 Dec 2025, \d\d:00/)
  })
  it('drop the filter for what they cover when the whole audit log is shown', async () => {
    show(row('1', { covered: 0 }))
    await open('/decisions?covers=nothing', <Decisions />)
    expect(where.get().params.covers).toBe('nothing')
    await userEvent.setup().selectOptions(await screen.findByRole('combobox', { name: 'Decisions shown' }), 'yes')
    await waitFor(() => expect(where.get().params).toEqual({ history: 'yes', covers: undefined }))
    await waitFor(() => expect(vi.mocked(api.list).mock.lastCall?.[1]).not.toHaveProperty('covers', 'nothing'))
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'What they cover' })).toBeDisabled())
  })
  it('say of one for many findings that it covers none of them', async () => {
    show(row('1', { cve: undefined, reason: 'Replaced soon', covered: 0, many: { findings: 12, cves: 3, hosts: 4, holds: 0 } }))
    await open('/decisions?covers=nothing', <Decisions />)
    expect(await screen.findByRole('cell', { name: /^Covers none of its 12 findings now/ })).toBeInTheDocument()
  })
})

describe('decisions for many findings', () => {
  const set = (id: string, change: Partial<DecisionSet> = {}) => ({ id, text: 'Set ' + id, state: 'active', actor: 'bob', name: 'Bob', at: '2025-12-22T10:00:00Z', expires: '2027-01-05', count: 5, holds: 5, back: [], ...change }) as unknown as DecisionSet
  const names = () => screen.getAllByRole('row').slice(1).filter((r) => !r.hidden && !r.dataset.away).map((r) => within(r).getAllByRole('link')[0]?.textContent)

  it('can be sorted and filtered when there are more than one page has', async () => {
    const all = Array.from({ length: 60 }, (_, i) => set(String(i), { count: i + 1 }))
    vi.mocked(api.sets).mockImplementation((offset, limit) => Promise.resolve({ ...page(all.slice(offset, offset + limit)), total: all.length }))
    await open('/decisions/many', <Many />)
    const user = userEvent.setup()
    const head = await screen.findByRole('button', { name: 'When saved' })
    await user.click(head) // figures begin with the largest
    expect(names()[0]).toBe('Set 59')
    await user.click(head)
    expect(names()[0]).toBe('Set 0')
    expect(screen.getByRole('button', { name: 'Filter What was chosen' })).toBeInTheDocument()
    expect(screen.getByRole('navigation', { name: 'Pages' })).toBeInTheDocument()
  })
  const one = (change: Partial<DecisionSet>) => vi.mocked(api.set).mockResolvedValue(set('1', { cves: 1, hosts: 1, bySeverity: [0, 0, 5, 0, 0], reason: 'Later', owner: 'Web team', away: 0, own: false, undo: false, mayApprove: false, ...change }))
  it.each<[Partial<DecisionSet>, string]>([[{}, 'Revoke all of it'], [{ state: 'ended' }, 'Accept again'], [{ new: 3 }, 'Look at them']])('keep the actions of one in sight for readers: %o', async (change, name) => {
    one(change)
    await open('/decisions/many/1', <Many />, { user: reader })
    expect(await screen.findByRole('button', { name })).toBeDisabled()
    expect(screen.getByRole('button', { name }).title).toMatch(/not decide/)
  })
  it('say to who asked for one that somebody else has to approve it', async () => {
    one({ state: 'waiting', own: true })
    await open('/decisions/many/1', <Many />)
    expect(await screen.findByRole('button', { name: /^Approve/ })).toBeDisabled()
    expect(screen.getByRole('button', { name: /^Approve/ }).title).toBe('Another person has to approve it')
    expect(screen.getByRole('button', { name: 'Withdraw all of it' })).toBeEnabled()
  })
  it('keep "Accept many findings" in sight for readers and during a pause', async () => {
    vi.mocked(api.sets).mockResolvedValue(page([]))
    await open('/decisions/many', <Many />, { user: reader })
    expect(await screen.findByRole('button', { name: 'Accept many findings' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Accept many findings' }).title).toMatch(/not decide/)
  })
})

describe('requests', () => {
  const request: ExceptionRequest = { id: 'r', at: '2025-12-22T10:00:00Z', cve: 'CVE-2027-1', hosts: [{ id: '1', name: 'web' }], reason: 'Later', until: '2027-01-05', actor: 'bob', name: 'Bob', answer: null }
  it('are those of everybody during a pause too', async () => {
    vi.mocked(api.requests).mockResolvedValue(page([request]))
    await open('/decisions/requests', <Requests />, { stale: true })
    expect(await screen.findByText(/^Asked by Bob \(bob\.b\) 22 Dec 2025/)).toBeInTheDocument()
    expect(screen.queryByText(/Your requests/)).toBeNull()
    expect(screen.queryByText('No answer yet.')).toBeNull()
    expect(screen.getByRole('button', { name: 'Decide' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Decide' }).title).toMatch(paused)
    expect(screen.getByRole('button', { name: 'Decline' })).toBeEnabled()
  })
  it('are the own ones for a reader', async () => {
    vi.mocked(api.requests).mockResolvedValue(page([{ ...request, actor: undefined, name: undefined }]))
    await open('/decisions/requests', <Requests />, { user: reader })
    expect(await screen.findByText(/^Your requests/)).toBeInTheDocument()
    expect(screen.getByText('No answer yet.')).toBeInTheDocument()
  })
})
