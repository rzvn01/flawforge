import { tr } from '@/lang'
import type { TicketRow } from '@/types'

/** The number of a ticket, as a link when the ticket system has an address for it. */
export const TicketLink = ({ ticket: { url, number } }: { ticket: TicketRow }) =>
  url ? (
    <a className="text-action hover:underline" target="_blank" rel="noopener noreferrer" href={url}>
      {number || tr('Open')}
    </a>
  ) : (
    number || tr('Sent')
  )
