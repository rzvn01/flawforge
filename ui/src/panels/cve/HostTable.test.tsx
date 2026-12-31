import { QueryClientProvider } from '@tanstack/react-query'
import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { ShownProvider } from '@/navigation'
import { cvePanel, dialog } from '@/panels'
import { CvePanel } from '@/panels/CvePanel'
import { rowsPerPage } from '@/preferences'
import { client, DataProvider } from '@/queries'
import { cve, host, summary } from '@/test/data'
import type { CveHost, Summary } from '@/types'

vi.mock('@/api')

const none = { items: [], total: 0, limit: null, offset: 0 }
beforeEach(() => {
  client.clear()
  dialog.set(null)
  rowsPerPage.set(25)
  // jsdom has no modal dialogs and no popovers.
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true
  }
  HTMLDialogElement.prototype.close = function () {
    this.open = false
  }
  HTMLElement.prototype.showPopover = vi.fn()
  Element.prototype.scrollTo = vi.fn()
  vi.mocked(api.exportUrl).mockReturnValue('api/v1/exports/vulnerability-hosts.csv')
  vi.mocked(api.cveChanges).mockResolvedValue(none)
  vi.mocked(api.comments).mockResolvedValue(none)
  vi.mocked(api.tickets).mockResolvedValue(none)
  vi.mocked(api.cveInfo).mockResolvedValue({ info: { description: 'A flaw.', links: [] }, installed: {} })
})

async function show(hosts: CveHost[], change: Partial<Summary> = {}) {
  const detail = cve(hosts)
  vi.mocked(api.detail).mockResolvedValue(detail)
  cvePanel.set({ id: detail.id, severity: null, all: true })
  act(() => {
    render(
      <QueryClientProvider client={client}>
        <DataProvider value={summary(change)}>
          <ShownProvider value={{ page: 'Vulnerabilities', params: {}, number: 1, rows: 25 }}>
            <CvePanel />
          </ShownProvider>
        </DataProvider>
      </QueryClientProvider>,
    )
  })
  await screen.findByRole('searchbox', { name: /^Find / })
}
const names = () => [...document.querySelectorAll('#hosts [data-review]')].map((b) => b.getAttribute('data-review'))
function one(selector: string) {
  const found = document.querySelector<HTMLButtonElement>(selector)
  if (!found) throw Error('Not on the page: ' + selector)
  return found
}
const heading = (name: string) => within(one('#hosts thead')).getByRole('button', { name })
const button = (action: string) => one(`#drawer [data-action="${action}"]`)
const whyOf = (id: string) => one(`td:not([data-slot]) > [data-versions=${id}]`)

const three = [host('a', { due: '2027-03-01', severity: 'high', cvss: 8.9 }), host('b', { due: '2026-12-02', severity: 'critical', cvss: 9.1 }), host('c', { severity: 'critical', cvss: 9.8 })]

it('leaves hosts out of a decision that a filter hides', async () => {
  await show([host('a', { group: 'One' }), host('b', { group: 'Two' })])
  await userEvent.click(screen.getByRole('checkbox', { name: 'Select A' }))
  await userEvent.type(screen.getByRole('searchbox', { name: /^Find / }), 'two')
  expect(button('bulk')).toBeDisabled()
  await userEvent.click(screen.getByRole('checkbox', { name: 'Select B' }))
  await userEvent.click(button('bulk'))
  expect(dialog.get()).toMatchObject({ kind: 'review', hosts: [{ id: 'b' }] })
})
it('sorts the hosts of all pages', async () => {
  rowsPerPage.set(2)
  await show(three)
  expect(names()).toEqual(['a', 'b'])
  await userEvent.click(heading('Due'))
  expect(names()).toEqual(['b', 'a'])
  await userEvent.click(heading('Severity'))
  await userEvent.click(heading('Severity'))
  expect(names()).toEqual(['c', 'b'])
  expect(screen.getByRole('columnheader', { name: /Severity/ })).toHaveAttribute('aria-sort', 'descending')
  await userEvent.click(heading('Severity'))
  expect(names()).toEqual(['a', 'b'])
})
it('filters the hosts of all pages by a column, and can clear that when nothing is left', async () => {
  rowsPerPage.set(2)
  await show(three)
  await userEvent.click(heading('Filter Severity'))
  expect([...document.querySelectorAll('[data-slot=column-menu] label')].map((l) => l.textContent)).toEqual(['8.9 High1', '9.1 Critical1', '9.8 Critical1'])
  const box = screen.getByRole('textbox', { name: 'Filter this column', hidden: true })
  fireEvent.change(box, { target: { value: '9.8' } })
  expect(names()).toEqual(['c'])
  expect(screen.getByText('1 of 3 rows match the filter.')).toBeInTheDocument()
  fireEvent.change(box, { target: { value: '7.7' } })
  expect(names()).toEqual([])
  await userEvent.click(button('clear-columns'))
  expect(names()).toEqual(['a', 'b'])
})
it('keeps a sorted row in its place when its reasons open', async () => {
  vi.mocked(api.whyHere).mockRejectedValue(new Error('No answer'))
  await show(three)
  await userEvent.click(heading('Severity'))
  expect(names()).toEqual(['a', 'b', 'c'])
  await userEvent.click(whyOf('a'))
  expect(await screen.findByText('No answer')).toBeInTheDocument()
  expect(names()).toEqual(['a', 'b', 'c'])
  expect(document.querySelector('[data-slot=installed]')?.previousElementSibling?.querySelector('[data-review=a]')).not.toBeNull()
})
it.each([
  ['a reader', { edit: false }, {}, /^Your role can view/, /^Your role can view/],
  ['a team analyst', { edit: false, teamReader: true, teamDecides: true }, {}, undefined, /one by one/],
  ['an analyst while Wazuh is not read', { edit: true }, { stale: true }, /paused/, /paused/],
  ['an analyst', { edit: true }, {}, undefined, undefined],
] as const)('keeps the decisions in sight for %s, with the reason when they are off', async (_, user, change, review, rule) => {
  await show([host('a')], { user: { ...summary().user, ...user }, ...change })
  const ofHost = screen.getByRole('button', { name: 'Review A' })
  for (const [el, why] of [[ofHost, review], [button('group'), rule], [button('rule'), rule]] as const) {
    if (!why) expect(el).toBeEnabled()
    else {
      expect(el).toBeDisabled()
      expect(el.title).toMatch(why)
    }
  }
  expect(button('bulk')).toBeDisabled()
  if (review) expect(button('bulk').title).toMatch(review)
})
it.each([
  ['a reader', { edit: false }, {}, /not decide/, /^Only analysts/, /^Only an analyst/],
  ['a team analyst', { edit: false, teamDecides: true }, {}, undefined, /^Only analysts who see all/, /^Only people who see all/],
  ['an analyst during a pause', { edit: true }, { stale: true }, /paused/, undefined, /paused/],
] as const)('keeps the selection, the assignment and the forms in sight for %s', async (_, user, change, pick, take, write) => {
  await show([host('a', { severity: 'high', due: '2027-03-01' })], { tickets: 'own', user: { ...summary().user, ...user }, ...change })
  const check = (el: HTMLElement, why?: RegExp) => {
    if (!why) return expect(el).toBeEnabled()
    expect(el).toBeDisabled()
    expect(el.closest<HTMLElement>('[title]')?.title).toMatch(why)
  }
  for (const el of [screen.getByRole('checkbox', { name: 'Select A' }), screen.getByRole('checkbox', { name: 'Select all on this page' }), button('cpickall')]) check(el, pick)
  check(button('take'), take)
  check(button('giveback'), take ?? /^Nothing here is assigned to you/)
  check(button('cpicknone'), /^Nothing is selected/)
  await screen.findByText('No comments yet.')
  for (const name of ['Add comment', 'Save rating', 'Create ticket']) check(await screen.findByRole('button', { name, hidden: true }), write)
})
it.each([[true], [undefined]])('asks why a host is affected only when the role may know: own teams only %s', async (teamReader) => {
  await show([host('a')], { user: { ...summary().user, edit: false, teamReader } })
  const why = whyOf('a')
  expect(why.disabled).toBe(!!teamReader)
  expect(why.title).toMatch(teamReader ? /^Not shown to your role/ : /^Why is A affected/)
})
it('names a custom rating and who is assigned', async () => {
  await show([host('a', { severity: 'low', rated: 'high', taken: { actor: 'local:dana', name: 'Dana', at: '2026-12-22T10:00:00.000Z' } }), host('b', { taken: { actor: 'ada', name: 'Ada', at: '2026-12-22T10:00:00.000Z' } })])
  expect(document.querySelector('#hosts [data-slot=own-rating]')).toHaveTextContent(', custom rating: High')
  expect(screen.getByRole('img', { name: 'Assigned to Dana since 22 Dec 2026' })).toBeInTheDocument()
  expect(screen.getByRole('img', { name: 'Assigned to you since 22 Dec 2026' })).toBeInTheDocument()
})
it('says what could not be loaded, and tries again', async () => {
  vi.mocked(api.cveInfo).mockRejectedValueOnce(new Error('No answer'))
  vi.mocked(api.comments).mockRejectedValueOnce(new Error('No answer'))
  vi.mocked(api.tickets).mockRejectedValueOnce(new Error('No answer'))
  await show([host('a', { due: '2027-03-01' })], { tickets: 'own' })
  expect(await screen.findByText('Description and installed versions could not be loaded. No answer')).toBeVisible()
  expect(screen.queryByText(/^Loading description/)).toBeNull()
  for (const part of ['Comments', 'Tickets']) expect(await screen.findByText(`${part} could not be loaded. No answer`)).toBeVisible()
  await userEvent.click(within(one('[data-slot=cve-more] > [data-slot=not-loaded]')).getByRole('button'))
  expect(await screen.findByText('A flaw.')).toBeInTheDocument()
  await userEvent.click(within(one('#comments [data-slot=not-loaded]')).getByRole('button'))
  expect(await screen.findByText('No comments yet.')).toBeVisible()
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
  expect(await screen.findByText('Tickets (0)')).toBeInTheDocument()
  expect(screen.queryByText(/could not be loaded/)).toBeNull()
})
