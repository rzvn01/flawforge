import { rich } from '@/rich'
import { stop, tr } from '@/lang'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useEffect, type SyntheticEvent } from 'react'
import type { Params } from '@/address'
import * as api from '@/api'
import { notify } from '@/messages'
import { closeDialog, filledIn } from '@/panels'
import { AgainField, hadTicket, SystemField, TicketState, ticketFields } from '@/parts/tickets'
import { TicketLink } from '@/parts/TicketLink'
import { Button } from '@/parts/ui/button'
import { ErrorText, Field, Input, Textarea } from '@/parts/ui/form'
import { isSending, newTickets, stepTicketsQuery, useData } from '@/queries'
import type { AssetKind, PlanStep } from '@/types'
import { localDay, messageOf, plural, ticketMade, ticketProgress } from '@/words'

/** A ticket for a step of the patch plan, for the hosts of the plan. */
export function TicketDialog({ step, of, plan }: { step: PlanStep; of: AssetKind; plan: Params }) {
  const { demo } = useData()
  const { data: found } = useQuery(stepTicketsQuery(step.key))
  const tickets = found?.items ?? []
  const create = useMutation({
    mutationKey: ['ticket'],
    mutationFn: api.createStepTicket,
    onSuccess: async (ticket) => {
      closeDialog()
      notify(`${ticketMade(ticket, plural(ticket.count, of))}${demo ? stop() + tr('In this demo it goes nowhere.') : ''}`)
      await newTickets()
    },
    onError: newTickets, // one without an answer is in the list too
  })
  useEffect(() => () => filledIn.set(false), [])
  function submit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault()
    if (!isSending('ticket')) create.mutate({ plan: new URLSearchParams(plan as Record<string, string>).toString(), update: step.key, ...ticketFields(e.currentTarget) })
  }
  return (
    <div className="p-5">
      <h2 id="modal-title" className="text-lg font-semibold">{tr('Create a ticket')}</h2>
      <p data-slot="target" className="my-3 rounded-control bg-raised px-3 py-2.5 text-[13px] wrap-anywhere">{rich('{strong} on {hosts} in this list. What an open ticket has already is left out, and the ticket says so.', { strong: <strong className="font-semibold">{step.name}</strong>, hosts: plural(step.hosts, of) })}</p>
      {tickets.length > 0 && (
        <ul className="mb-3 grid gap-1 text-[13px]">
          {tickets.slice(0, 5).map((t) => (
            <li key={t.id} className="wrap-anywhere">{rich('{ticketlink}, {at}, {teamName}. Hosts left: {t}. {ticketstate}', { ticketlink: <TicketLink ticket={t} />, at: localDay(t.at), teamName: t.teamName, t: ticketProgress(t), ticketstate: <TicketState ticket={t} /> })}</li>
          ))}
        </ul>
      )}
      <form data-slot="step-ticket" className="grid gap-3" onSubmit={submit} onInput={() => filledIn.set(true)}>
        <SystemField team={plan.team ?? 'all'} />
        <Field name={tr('Title')}>
          <Input name="title" maxLength={200} required defaultValue={tr('Update {name}', { name: step.name }).slice(0, 200)} />
        </Field>
        <Field name={tr('Note (optional)')}>
          <Textarea name="note" rows={2} maxLength={2000} />
        </Field>
        <AgainField tickets={tickets} />
        <ErrorText>{create.error ? messageOf(create.error) : ''}</ErrorText>
        <div className="flex justify-end gap-2 pt-1">
          <Button data-action="cancel" onClick={closeDialog}>{tr('Cancel')}</Button>
          <Button type="submit" variant="primary" aria-disabled={create.isPending || undefined}>{hadTicket(tickets) ? tr('Create a new ticket') : tr('Create ticket')}</Button>
        </div>
      </form>
    </div>
  )
}
