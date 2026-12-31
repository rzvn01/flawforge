import { QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen, within } from '@testing-library/react'
import { beforeEach, expect, it } from 'vitest'
import type { Params } from '@/address'
import { ShownProvider } from '@/navigation'
import { client, DataProvider, listQuery } from '@/queries'
import { summary } from '@/test/data'
import type { Summary } from '@/types'
import { Vulnerabilities } from './Vulnerabilities'

beforeEach(() => client.clear())

const risk = { overdue: 5, kev: 0, mine: 0, unconfirmed: 0, unreported: 0, unlisted: 0, fixable: 3, taken: 0, noFix: { 'not-yet': 2 } }
function show(params: Params, change: Partial<Summary> = {}) {
  const at = { params, number: 1, rows: 25 }
  client.setQueryData(listQuery('vulnerabilities', at).queryKey, { total: 0, items: [], findings: 0, risk, limit: 25, offset: 0, number: 1 })
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary(change)}>
        <ShownProvider value={{ page: 'Vulnerabilities', ...at }}>
          <Vulnerabilities />
        </ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
  return { column: within(screen.getByRole('region', { name: 'Filters' })), line: within(document.querySelector<HTMLElement>('[data-slot=filters]') ?? document.body) }
}

it('keeps filters in sight that would list nothing, in the column and in the line', () => {
  const { column, line } = show({ state: 'open' })
  for (const name of ["On my teams' hosts", 'Known exploited CVEs', 'Fix not confirmed', 'No longer reported', 'Program not in the list', 'Assigned to me', 'Investigating']) expect(column.getByRole('button', { name: new RegExp(`^${name} ?0$`) }), name).toBeDisabled()
  expect(column.getByRole('button', { name: /^Past-due findings ?5$/ })).toBeEnabled()
  for (const [name, text] of [['Hosts', 'My teams (0)'], ['Fix confirmed', 'Not confirmed (0)'], ['Reported', 'No longer reported (0)'], ['Why it is still open', 'Program not in the list (0)']] as const) {
    expect(line.getByRole('combobox', { name }), name).toBeDisabled()
    expect(line.getByRole('combobox', { name })).toHaveDisplayValue(text)
  }
})
it('disables the answers in the line that would list nothing', () => {
  const { line } = show({ state: 'open' })
  for (const name of ['Investigating (0)', 'Will not be fixed (0)', 'Assigned to me (0)']) expect(line.getByRole('option', { name }), name).toBeDisabled()
  for (const name of ['Fix available', 'Not fixed yet', 'Unassigned']) expect(line.getByRole('option', { name }), name).toBeEnabled()
})
it('has every filter of the column in the line as well, where nothing hides it in a narrow window', () => {
  const { line } = show({ mine: 'yes', unconfirmed: 'yes' }, { myHosts: 2, unconfirmed: 4 })
  for (const name of ['Review status', 'Exploit status', 'Due date', 'Hosts', 'How these filters go together', 'Fix', 'Assignment', 'Fix confirmed', 'Reported', 'Why it is still open']) {
    // Hidden only where the column stands beside it.
    expect(line.getByRole('combobox', { name }).className, name).toMatch(/(^| )desk:hidden( |$)/)
    expect(line.getByRole('combobox', { name }).className, name).not.toMatch(/(^| )hidden( |$)/)
  }
  expect(line.getByRole('combobox', { name: 'Hosts' })).toHaveDisplayValue('My teams')
  expect(line.getByRole('combobox', { name: 'Fix confirmed' })).toHaveDisplayValue('Not confirmed')
})
it('offers Any and All once two of the risk filters are set, and says so before', () => {
  const first = show({ kev: 'yes' })
  expect(first.column.getByRole('button', { name: 'Any of these' })).toBeDisabled()
  expect(first.column.getByRole('button', { name: 'Any of these' }).title).toMatch(/^Choose two or more/)
  expect(first.line.getByRole('combobox', { name: 'How these filters go together' })).toBeDisabled()
  cleanup()
  const { column, line } = show({ kev: 'yes', overdue: 'yes', match: 'any' })
  expect(column.getByRole('button', { name: 'Any of these' })).toHaveAttribute('aria-pressed', 'true')
  expect(line.getByRole('combobox', { name: 'How these filters go together' })).toHaveDisplayValue('Any of these')
})
it('never disables a filter that is on', () => {
  const { column } = show({ state: 'open', kev: 'yes', taken: 'me' }, { user: { ...summary().user, edit: false } })
  expect(column.getByRole('button', { name: /^Known exploited CVEs/ })).toBeEnabled()
  expect(column.getByRole('button', { name: /^Assigned to me/ })).toBeEnabled()
})
it('shows a reader why nothing can be assigned to them', () => {
  const { column } = show({}, { user: { ...summary().user, edit: false } })
  const me = column.getByRole('button', { name: /^Assigned to me/ })
  expect(me).toBeDisabled()
  expect(me).toHaveAttribute('title', 'Only analysts can assign findings to themselves')
})
