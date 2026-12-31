import { expect, it } from 'vitest'
import { ticketProgress, ticketState } from '@/words'
import { hadTicket } from './tickets'
import type { TicketRow } from '@/types'

const ticket = (change: Partial<TicketRow> = {}): TicketRow => ({ id: '1', cve: 'CVE-1', pkg: 'a', title: 't', team: 'all', teamName: 'All teams', actor: 'ana', at: '2026-12-21T10:00:00Z', count: 5, left: 3, in: 'Jira', ...change })

it('never calls a closed ticket fixed', () => {
  expect(ticketState(ticket({ state: 'closed', word: 'Done' }))).toEqual({ text: 'Closed in Jira, still found on 3 hosts', bad: true })
  expect(ticketState(ticket({ state: 'closed', left: 1 })).text).toBe('Closed in Jira, still found on 1 host')
  expect(ticketState(ticket({ state: 'closed', left: 0 }))).toEqual({ text: 'Closed in Jira', bad: false })
  expect(ticketState(ticket({ state: 'gone', in: 'GitHub' })).text).toBe('Not in GitHub any more, still found on 3 hosts')
})
it('says what the system says, and when nobody knows', () => {
  expect(ticketState(ticket({ state: 'open', word: 'In progress' })).text).toBe('In progress')
  expect(ticketState(ticket()).text).toBe('')
  expect(ticketState(ticket({ state: 'unsure' })).text).toBe('Not known yet whether Jira has it')
  expect(ticketState(ticket({ state: 'lost' })).text).toBe('Did not arrive in Jira')
})
it('tells what is proven from what is only not there any more', () => {
  expect(ticketProgress(ticket())).toBe('3 of 5')
  expect(ticketProgress(ticket({ left: 0, proven: 'no' }))).toBe('None, not proven')
  expect(ticketProgress(ticket({ left: 0, proven: 'yes' }))).toBe('All 5 done')
  expect(ticketProgress(ticket({ left: 0 }))).toBe('All 5 done')
  expect(ticketProgress(ticket({ state: 'lost' }))).toBe('–')
})
it('offers a new ticket only when the old one is closed and something is left', () => {
  expect(hadTicket([ticket({ state: 'closed' })])).toBe(true)
  expect(hadTicket([ticket({ state: 'closed', left: 0 }), ticket({ state: 'open' }), ticket()])).toBe(false)
})
