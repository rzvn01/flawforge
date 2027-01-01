import { tr } from '@/lang'
import { cn } from '@/lib/cn'
import { openCve } from '@/queries'
import type { Change } from '@/types'
import { linkToCve } from '@/address'
import { daysText, nameOf, shortDate } from '@/words'
import { changeName, foundText, reasonOf } from '@/changes'
import { aroundHostName, HostName } from './cells'
import { SortCell } from './lists'
import { Cell, HeadCell, Row, RowLink, SecondLine, Table, TableHead } from './ui/table'

const PlainHead = (head: { column: string; name: string; className?: string; say?: unknown }) => <HeadCell className={head.className}>{head.name}</HeadCell>
/** Findings that were fixed or came back. The host is named where the rows are about more than one. */
export function ChangeRows({ rows, hosts, listed }: { rows: Change[]; hosts?: boolean; /** It is the list of its page, which the server sorts. */ listed?: boolean }) {
  const Head = listed ? SortCell : PlainHead
  return (
    <Table>
      <TableHead>
        <Head column="day" name={tr('Day')} className="w-34 max-sm:hidden" />
        <Head column="kind" name={tr('Change')} say={(kind: string) => changeName({ kind: kind as Change['kind'] })} className="w-26 desk:w-48 max-sm:pl-(--edge)" />
        <Head column="cve" name="CVE" className="sm:w-48" />
        {hosts && <Head column="host" name={tr('Host')} className="max-sm:hidden" />}
        <Head column="severity" name={tr('Severity')} className={cn('max-desk:hidden', hosts && 'w-34')} />
        <Head column="days" name={tr('Time to fix')} className="w-28 sm:w-54 desk:w-64" />
      </TableHead>
      <tbody>
        {rows.map((x) => (
          <Row key={x.day + x.cve + x.host + x.kind} data-cve={x.cve} onClick={() => void openCve(x.cve)}>
            <Cell className="font-figures max-sm:hidden">{shortDate(x.day)}</Cell>
            <Cell className={cn('max-sm:pl-(--edge)', (x.kind === 'reopened' || x.kind === 'restored') && 'text-late')}>
              {/* Between a phone and a laptop there is no room for more, and the host needs its own. */}
              <span className="whitespace-normal">{changeName(x)}</span>
              {x.by && <small className="block text-xs whitespace-normal text-muted">{foundText(x)}</small>}
              {reasonOf(x) && <small className="block text-xs whitespace-normal text-muted">{reasonOf(x)}</small>}
              {x.proof && <small data-slot="proof" className="block text-xs whitespace-normal text-muted">{x.proof}</small>}
            </Cell>
            <Cell className="font-figures font-semibold">
              <RowLink href={linkToCve(x.cve)}>{x.cve}</RowLink>
              <SecondLine title={[shortDate(x.day), hosts && x.name].filter(Boolean).join(', ')}>
                {shortDate(x.day)}
                {hosts && ', ' + x.name}
              </SecondLine>
              {x.pkg && <small data-cut data-slot="package" title={x.pkg} className="block truncate font-sans text-xs font-normal text-muted">{x.pkg}</small>}
            </Cell>
            {hosts && <Cell className={cn('font-figures max-sm:hidden', aroundHostName)}><HostName name={x.name} /></Cell>}
            <Cell className="max-desk:hidden">{nameOf(x.severity)}</Cell>
            <Cell>
              <span className="font-figures">{x.kind === 'fixed' ? daysText(x.days ?? null) : '–'}</span>
              {x.days != null && x.ontime === false && <small className="ml-2 text-xs text-late max-sm:sr-only">{tr('deadline missed')}</small>}
            </Cell>
          </Row>
        ))}
      </tbody>
    </Table>
  )
}
