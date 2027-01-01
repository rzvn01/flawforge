import { tr } from '@/lang'
import { rich } from '@/rich'
import type { TicketRow } from '@/types'
import { useData } from '@/queries'
import { cn } from '@/lib/cn'
import { Checkbox, Field, Select } from '@/parts/ui/form'
import { ticketState } from '@/words'

/** What the ticket system says about a ticket: "Closed in Jira, still found on 3 hosts". */
export function TicketState({ ticket, className }: { ticket: TicketRow; className?: string }) {
  const { text, bad } = ticketState(ticket)
  return text && <span data-slot="ticket-state" className={cn(bad && 'text-late', className)}>{text}</span>
}

/** Where the ticket goes, when there is a choice. The one of the team comes first, then one for all teams. */
export function SystemField({ team }: { team: string }) {
  const { ticketSystems: systems } = useData()
  if (systems.length < 2) return null
  const usual = systems.find((s) => s.teams.includes(team)) ?? systems.find((s) => !s.teams.length) ?? systems[0]
  return (
    <Field name={tr('Ticket system')}>
      <Select key={team} name="system" defaultValue={usual?.id}>
        {systems.map((s) => (
          <option key={s.id} value={s.id}>{s.name}</option>
        ))}
      </Select>
    </Field>
  )
}

/** Only a person can say that a ticket does not count any more when its system cannot be read. */
export function AgainField({ tickets }: { tickets: TicketRow[] }) {
  const unknown = tickets.filter((t) => t.left && !t.state)
  if (!unknown.length) return null
  return (
    <label className="grid cursor-pointer grid-cols-[16px_minmax(0,1fr)] gap-x-2.5 text-[13px]">
      <Checkbox name="again" value="yes" className="mt-0.5" />
      <span>{rich('Also for what has a ticket. FlawForge cannot see whether {x1} is still open.', { x1: unknown.slice(0, 3).map((t) => t.number ?? tr('it')).join(', ') })}</span>
    </label>
  )
}

/** What the fields of a form for a ticket say. */
export function ticketFields(form: HTMLFormElement) {
  const data = new FormData(form)
  const text = (name: string) => {
    const value = data.get(name)
    return typeof value === 'string' ? value : ''
  }
  return { title: text('title'), note: text('note'), ...(text('system') && { system: text('system') }), ...(text('again') && { again: true }) }
}
/** There was one before, and what it is about is still found. */
export const hadTicket = (tickets: TicketRow[]) => tickets.some((t) => t.left && (t.state === 'closed' || t.state === 'gone'))
