import { QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import { useStore } from '@/lib/store'
import { go, ShownProvider, where } from '@/navigation'
import * as api from '@/api'
import { client } from '@/queries'
import { rowsPerPage } from '@/preferences'
import { SortCell } from '@/parts/lists'
import { Cell, HeadCell, Part, Row, SecondLine, Table, TableHead } from './table'

beforeEach(() => {
  // jsdom hides a popover, but cannot show it. What is hidden takes no keyboard.
  HTMLElement.prototype.showPopover = function () {
    this.style.display = 'block'
  }
})

/** Longer than two pages: each system has 60 rows, and some of both are on every page. */
const systems = Array.from({ length: 120 }, (_, i) => ({ name: i % 2 ? 'Windows 10' : 'Debian 13', id: 'host-' + i }))
const names = () => screen.getAllByRole('row').slice(1).filter((tr) => !tr.hidden).map((tr) => tr.querySelector('td')?.firstChild?.textContent)

it('finds the rows of every page by the name in the first cell', async () => {
  rowsPerPage.set(50)
  render(
    <Table>
      <TableHead><HeadCell>System</HeadCell></TableHead>
      <tbody>
        {systems.map((s) => (
          <Row key={s.id}>
            <Cell><span>{s.name}</span><SecondLine title="Edition">{s.id}</SecondLine><SecondLine title="Update">Known</SecondLine></Cell>
          </Row>
        ))}
      </tbody>
    </Table>,
  )
  await userEvent.click(screen.getByRole('button', { name: 'Filter System' }))
  const menu = within(screen.getByLabelText('Sort and filter'))
  expect(menu.getAllByRole('checkbox', { hidden: true }).map((box) => box.closest('label')?.textContent)).toEqual(['Debian 1360', 'Windows 1060'])
  await userEvent.click(menu.getByLabelText(/^Debian 13/))
  expect(names()).toHaveLength(60)
  expect(new Set(names())).toEqual(new Set(['Windows 10']))
})

it('sorts by the value of a cell, and lists the values to filter by in the same order', async () => {
  const times = [['2 Dec, 08:00', '2026-12-02T08:00:00Z'], ['30 Nov, 09:00', '2026-11-30T09:00:00Z'], ['Never', ''], ['11:15', '2026-12-03T11:15:00+01:00']] as const
  render(
    <Table>
      <TableHead><HeadCell>Last sign-in</HeadCell></TableHead>
      <tbody>{times.map(([text, at]) => <Row key={text}><Cell value={at}>{text}</Cell></Row>)}</tbody>
    </Table>,
  )
  const sort = screen.getByRole('button', { name: 'Last sign-in' })
  await userEvent.click(sort)
  expect(names()).toEqual(['30 Nov, 09:00', '2 Dec, 08:00', '11:15', 'Never'])
  await userEvent.click(sort)
  expect(names()).toEqual(['11:15', '2 Dec, 08:00', '30 Nov, 09:00', 'Never'])
  await userEvent.click(screen.getByRole('button', { name: 'Filter Last sign-in' }))
  expect(within(screen.getByLabelText('Sort and filter')).getAllByRole('checkbox', { hidden: true }).map((box) => box.nextSibling?.textContent)).toEqual(['30 Nov, 09:00', '2 Dec, 08:00', '11:15', 'Never'])
})

it('gives the keyboard to the menu of a column', async () => {
  render(<Table><TableHead><HeadCell>Name</HeadCell></TableHead><tbody><Row><Cell>web-1</Cell></Row></tbody></Table>)
  screen.getByRole('button', { name: 'Filter Name' }).focus()
  await userEvent.keyboard('{Enter}')
  expect(document.activeElement).toHaveTextContent('Sort ascending')
})

/** A list of the server, with the rows that fit on one page of it. */
function ServerList({ part, rows }: { part: 'page' | 'paged'; rows: string[] }) {
  return (
    <QueryClientProvider client={client}><ShownProvider value={{ ...useStore(where), rows: 25 }}><Part value={part}>
      <Table>
        <TableHead><SortCell column="name" name="Host" /></TableHead>
        <tbody>{rows.map((name) => <Row key={name}><Cell>{name}</Cell></Row>)}</tbody>
      </Table>
    </Part></ShownProvider></QueryClientProvider>
  )
}
const openAt = (path: string) => act(() => go('Hosts', Object.fromEntries(new URLSearchParams(path))))
it('sorts a list of the server from the menu of a heading as from the heading itself: for all pages, in the address', async () => {
  openAt('')
  render(<ServerList part="paged" rows={['b', 'a']} />)
  await userEvent.click(screen.getByRole('button', { name: 'Filter Host' }))
  await userEvent.click(within(screen.getByLabelText('Sort and filter')).getByText('Sort ascending'))
  expect(where.get().params).toMatchObject({ sort: 'name', direction: 'asc' })
  expect(names()).toEqual(['b', 'a']) // the server has not answered yet, and the page does not guess
})
it('filters a list of the server by a heading for all pages, in the address', async () => {
  vi.spyOn(api, 'columnValues').mockResolvedValue({ items: [{ text: 'a1', rows: 3 }, { text: '', rows: 40 }], total: 900 })
  openAt('q=a')
  render(<ServerList part="page" rows={['a1', 'a2']} />)
  await userEvent.click(screen.getByRole('button', { name: 'Filter Host' }))
  const menu = within(screen.getByLabelText('Sort and filter'))
  await userEvent.click(await menu.findByLabelText(/^\(empty\)/))
  expect(where.get().params).toEqual({ q: 'a', columns: '{"name":{"not":[""]}}' })
  expect(menu.getByText(/^and 898 more/)).toBeInTheDocument()
  expect(names()).toEqual(['a1', 'a2']) // the server has not answered yet, and the page does not guess
  await userEvent.click(menu.getByText('Select none'))
  await userEvent.click(menu.getByLabelText(/^a1/))
  expect(where.get().params.columns).toBe('{"name":{"only":["a1"]}}')
  await userEvent.click(menu.getByText('Clear filter'))
  expect(where.get().params.columns).toBeUndefined()
})
