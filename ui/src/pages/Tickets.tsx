import { richMany } from '@/rich'
import { tr } from '@/lang'
import { linkTo, linkToCve, type Params } from '@/address'
import { canEdit } from '@/decisions'
import { go } from '@/navigation'
import { FilterSelect, SortCell } from '@/parts/lists'
import { ListPage, useList } from '@/parts/ListPage'
import { TicketLink } from '@/parts/TicketLink'
import { TicketState } from '@/parts/tickets'
import { Cell, inRow, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { openCve, useData } from '@/queries'
import type { TicketRow } from '@/types'
import { aScanner } from '@/scanners'
import { localDay, personOf, ticketProgress, ticketState } from '@/words'

/** Where the update of a ticket is: the same package can have one for hosts and another for images. */
const updateOf = ({ update, kind }: TicketRow): Params => ({ step: update, kind })

export function Tickets() {
  const list = useList('tickets')
  const data = useData()
  return (
    <ListPage
      title={tr('Tickets')}
      about={tr('Tickets created from FlawForge, newest first. Hosts left: hosts of the ticket on which {data} still reports the CVE, or one of the CVEs of the update. A closed ticket does not count as fixed.', { data: aScanner(data) })}
      hint={tr('Search ticket, CVE, team or title')}
      list={list}
      none={tr('No tickets yet. {x1}', { x1: (canEdit(data) ? tr('Open a CVE and use Tickets to create one for its open findings, or an update.') : tr('An analyst creates them from a CVE.')) })}
      filters={<FilterSelect name="open" label={tr('Progress')} first={tr('All tickets')} options={[['yes', tr('With hosts left')]]} inPlace />}
    >
      <Table>
        <TableHead>
          <SortCell column="ticket" name={tr('Ticket')} className="w-21 sm:w-30" />
          <SortCell column="cve" name={tr('Vulnerability')} className="sm:w-48" />
          <SortCell column="title" name={tr('Title')} className="max-sm:hidden" />
          <SortCell column="state" name={tr('State')} className="w-70 max-desk:hidden" />
          <SortCell column="team" name={tr('Team')} className="w-1/8 max-desk:hidden" />
          <SortCell column="created" name={tr('Created')} className="w-34 max-desk:hidden" />
          <SortCell column="by" name={tr('By')} className="w-1/8 max-wide:hidden" />
          <SortCell column="left" name={tr('Hosts left')} numeric className="w-32 sm:w-36" />
        </TableHead>
        <tbody>
          {list.items.map((t) => (
            <Row key={t.id} data-cve={t.cve} onClick={inRow(() => void (t.cve ? openCve(t.cve) : go('Plan', updateOf(t))))}>
              <Cell>
                <TicketLink ticket={t} />
              </Cell>
              <Cell className="font-figures font-semibold max-[379px]:px-1 max-[379px]:text-[13px]">
                {t.cve ? <RowLink href={linkToCve(t.cve)} title={t.cve}>{t.cve}</RowLink> : <RowLink href={linkTo('Plan', updateOf(t))} title={t.pkg}>{t.pkg}</RowLink>}
                {!t.cve && <small className="block font-text text-xs font-normal text-muted">{richMany(t.findings ?? 0, 'Update, {n} CVE', 'Update, {n} CVEs', {  })}</small>}
                <SecondLine title={t.title}>{t.title}</SecondLine>
                {ticketState(t).bad && <SecondLine title={ticketState(t).text} className="whitespace-normal text-late">{ticketState(t).text}</SecondLine>}
              </Cell>
              <Cell data-cut className="max-sm:hidden" title={t.title}>{t.title}</Cell>
              <Cell data-cut className="max-desk:hidden" title={ticketState(t).text || tr('The ticket system does not say whether it is still open')}>{ticketState(t).text ? <TicketState ticket={t} /> : <span className="text-muted">{tr('Not known')}</span>}</Cell>
              <Cell data-cut className="max-desk:hidden" title={t.teamName}>{t.teamName}</Cell>
              <Cell className="max-desk:hidden">{localDay(t.at)}</Cell>
              <Cell data-cut className="max-wide:hidden" title={personOf(t)}>{personOf(t)}</Cell>
              <Cell numeric className="max-sm:whitespace-normal">{ticketProgress(t)}</Cell>
            </Row>
          ))}
        </tbody>
      </Table>
    </ListPage>
  )
}
