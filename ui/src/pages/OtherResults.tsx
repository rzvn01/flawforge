import { linkTo } from '@/address'
import { Severity } from '@/parts/cells'
import { ListPage, useList } from '@/parts/ListPage'
import { FilterSelect, SortCell } from '@/parts/lists'
import { Cell, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { useData } from '@/queries'
import { moment, nameOf } from '@/words'
import { BarFilter } from './vulnerabilities/BarFilter'

/** What scanners found that is no vulnerability. There is nothing to decide here: it goes when a report does not have it any more. */
export function OtherResults() {
  const list = useList('other-results')
  const data = useData()
  return (
    <ListPage
      title="Other results"
      about="What your scanners found besides vulnerabilities, such as an expired certificate or a weak cipher. They have no deadlines or decisions, and leave the list when the next report no longer has them."
      hint="Search result, host or port"
      list={list}
      none="No report has such a result."
      filters={
        <>
          <FilterSelect name="severity" label="Severity" first="All severities" options={data.levels.toReversed().map((l) => [l, nameOf(l)] as const)} />
          <BarFilter name="scanner" label="Scanner" first="All scanners" options={data.scanners.map((name) => [name, name] as const)} unusable={data.scanners.length < 2 && 'All results are from one scanner'} />
        </>
      }
    >
      <Table>
        <TableHead>
          <SortCell column="result" name="Result" />
          <SortCell column="severity" name="Severity" className="w-28" />
          <SortCell column="host" name="Host" className="w-1/5" />
          <SortCell column="where" name="Where" className="w-40 max-mid:hidden" />
          <SortCell column="scanner" name="Scanner" className="w-36 max-sm:hidden" />
          <SortCell column="scanned" name="Scanned" className="w-44 max-desk:hidden" />
        </TableHead>
        <tbody>
          {list.items.map((r) => (
            <Row key={[r.host, r.scanner, r.check, r.title, r.where].join(' ')} data-result={r.check}>
              <Cell>
                <span data-cut className="font-semibold" title={r.title}>{r.title}</span>
                <SecondLine title={r.check}>{r.check}</SecondLine>
              </Cell>
              <Cell><Severity of={r} /></Cell>
              <Cell><RowLink data-cut href={linkTo('Host', { id: r.host })} title={r.name}>{r.name}</RowLink></Cell>
              <Cell data-cut className="text-muted max-mid:hidden" title={r.where}>{r.where || '–'}</Cell>
              <Cell data-cut className="text-muted max-sm:hidden" title={r.scanner}>{r.scanner}</Cell>
              <Cell data-cut className="text-muted max-desk:hidden">{r.scanned ? moment(r.scanned) : '–'}</Cell>
            </Row>
          ))}
        </tbody>
      </Table>
    </ListPage>
  )
}
