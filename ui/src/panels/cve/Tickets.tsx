import { rich } from '@/rich'
import { stop, tr } from '@/lang'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Ticket } from 'lucide-react'
import { useState, type SyntheticEvent } from 'react'
import * as api from '@/api'
import { notify } from '@/messages'
import { AgainField, hadTicket, SystemField, TicketState, ticketFields } from '@/parts/tickets'
import { TicketLink } from '@/parts/TicketLink'
import { Button } from '@/parts/ui/button'
import { ErrorText, Field, Input, OffFields, Select, Textarea } from '@/parts/ui/form'
import { whyNotAnalyst } from '@/parts/whyOff'
import { isSending, newTickets, ticketsQuery, useData } from '@/queries'
import { everything } from '@/pages/decisions/scopeText'
import { countKinds, countOf, manyOf } from '@/scanners'
import type { CveDetail, TicketRow } from '@/types'
import { localDay, messageOf, num, personOf, ticketMade, ticketProgress, nameOf } from '@/words'
import { More, Quiet } from '@/parts/More'
import { NotLoaded } from './NotLoaded'

/** Tickets of the open CVE, and the form for a new one. */
export function Tickets({ cve }: { cve: CveDetail }) {
  const { data: found, error, errorUpdateCount, refetch } = useQuery(ticketsQuery(cve.id))
  const tickets = found?.items ?? []
  const isOpen = cve.hosts.some((h) => h.due)
  return (
    <More id="tickets" title={tr('Tickets{x1}', { x1: (found ? ` (${tickets.length})` : '') })} open={errorUpdateCount > 0}>
      {!found && error && <NotLoaded what={tr('Tickets')} error={error} again={refetch} />}
      {tickets.map((t) => (
        <article key={t.id} className="flex flex-wrap justify-between gap-x-4 border-b py-2 first:pt-0">
          <span>
            <strong className="font-semibold">
              <TicketLink ticket={t} />
            </strong>{' '}
            {t.title}
          </span>
          <small className="text-xs text-muted">{rich('{teamName}, {at}, {t}. Hosts left: {t4}', { teamName: t.teamName, at: localDay(t.at), t: personOf(t), t4: ticketProgress(t) })}</small>
          <TicketState ticket={t} className="basis-full text-[13px]" />
        </article>
      ))}
      {found && isOpen && <TicketForm key={tickets.length} cve={cve} tickets={tickets} />}
      {found && !tickets.length && !isOpen && <Quiet>{tr('No open findings, so there is nothing to ask for.')}</Quiet>}
    </More>
  )
}

function TicketForm({ cve, tickets }: { cve: CveDetail; tickets: TicketRow[] }) {
  const data = useData()
  const { owners, demo } = data
  const open = cve.hosts.filter((h) => h.due)
  const of = (id: string) => (id === 'all' ? open : open.filter((h) => (h.team ?? 'none') === id))
  const count = (id: string) => of(id).length
  const teams = [{ id: 'all', name: everything(countKinds(open)), n: open.length }, ...owners.map((o) => ({ ...o, n: count(o.id) })), { id: 'none', name: tr('{x1} without a team', { x1: nameOf(manyOf(countKinds(open))) }), n: count('none') }].filter(
    ({ id, n }) => n && (id !== 'none' || n < open.length),
  )
  // A team with an unfinished ticket says so, or the same hosts are asked for twice.
  const unfinished = (id: string) => tickets.find((t) => t.team === id && t.left && (!t.state || t.state === 'open' || t.state === 'unsure'))
  const [team, setTeam] = useState((teams.find((t) => !unfinished(t.id)) ?? teams[0])?.id ?? 'all')
  const mine = cve.hosts.filter((h) => team === 'all' || (h.team ?? 'none') === team)
  const closed = mine.filter((h) => !h.due)
  const waiting = mine.filter((h) => h.due && h.waiting)
  const create = useMutation({
    mutationKey: ['ticket'],
    mutationFn: api.createTicket,
    onSuccess: async (ticket) => {
      notify(`${ticketMade(ticket, countOf(ticket.count, countKinds(of(ticket.team))))}${demo ? stop() + tr('In this demo it goes nowhere.') : ''}`)
      await newTickets()
      document.querySelector<HTMLElement>('#tickets summary')?.focus({ preventScroll: true })
    },
    onError: newTickets, // one without an answer is in the list too
  })
  function submit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault()
    if (isSending('ticket')) return
    create.mutate({ cve: cve.id, team, ...ticketFields(e.currentTarget) })
  }
  return (
    <form data-slot="ticket-form" className="mt-2" onSubmit={submit}>
      <OffFields why={whyNotAnalyst(data, tr('create tickets'))}>
        <Field name={tr('For')}>
          <Select name="team" value={team} onChange={(e) => setTeam(e.target.value)}>
            {teams.map((t) => {
              const has = unfinished(t.id)
              return (
                <option key={t.id} value={t.id}>
                  {t.name} ({num(t.n)}){has && tr(', has ticket {x1}', { x1: (has.number ?? '') })}
                </option>
              )
            })}
          </Select>
        </Field>
        {(closed.length > 0 || waiting.length > 0) && (
          <p data-slot="left-out" className="text-[13px] text-muted">
            {closed.length > 0 && tr('Not in the ticket because of a decision, such as an accepted risk: {length}.', { length: countOf(closed.length, countKinds(closed)) }) + ' '}
            {waiting.length > 0 && tr('A decision awaits approval for {length}; the ticket says so.', { length: countOf(waiting.length, countKinds(waiting)) })}
          </p>
        )}
        <SystemField team={team} />
        <Field name={tr('Title')}>
          <Input name="title" maxLength={200} required defaultValue={cve.multiple ? cve.id : cve.pkg + ': ' + cve.id} />
        </Field>
        <Field name={tr('Note (optional)')}>
          <Textarea name="note" rows={2} maxLength={2000} />
        </Field>
        <AgainField tickets={tickets} />
        <ErrorText>{create.error ? messageOf(create.error) : ''}</ErrorText>
        <Button type="submit" className="justify-self-end" aria-disabled={create.isPending || undefined}>
          <Ticket />
          {hadTicket(tickets) ? tr('Create a new ticket') : tr('Create ticket')}
        </Button>
      </OffFields>
    </form>
  )
}
