import { tr } from '@/lang'
import { CheckCheck } from 'lucide-react'
import { linkTo, type Params } from '@/address'
import { cn } from '@/lib/cn'
import { go, useShown } from '@/navigation'
import { fixLine, FixVersion, KevTag, ScannerCell, scannerHead, Severity } from '@/parts/cells'
import { ListPage, useList } from '@/parts/ListPage'
import { ScannerFilters, scannerParams } from '@/parts/ScannerFilters'
import { dialog } from '@/panels'
import { Button } from '@/parts/ui/button'
import { SortCell } from '@/parts/lists'
import { Cell, HeadCell, inRow, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { useData } from '@/queries'
import type { AssetKind } from '@/types'
import { aOneOf, hasSeveral, headOf, kindsIn, kindsText, updateHead } from '@/scanners'
import { dayFromNow, num, shortDate } from '@/words'
import { whyNotMany, whyNotWithin } from '@/parts/whyOff'

export function Packages() {
  const list = useList('packages')
  const today = dayFromNow(0)
  const data = useData()
  const several = hasSeveral(data)
  // What a row counts, its click lists: the filters go along.
  const { params } = useShown()
  const within = scannerParams(params)
  const kinds = kindsIn(data, params)
  const whyNot = (pending: number) => whyNotMany(data, pending) ?? whyNotWithin(params)
  return (
    <ListPage
      title={tr('Packages')}
      about={tr('One row per package with what its update closes. Awaiting review, critical and past due count findings (a CVE on {kinds}).', { kinds: aOneOf(kinds) })}
      hint={tr('Search package')}
      list={list}
      none={data.wazuh ? tr('No package has findings. They appear here after a read that finds some.') : tr('No package has findings. They appear here after a report that finds some.')}
      actions={
        <Button data-action="many" disabled={!!whyNotMany(data)} title={whyNotMany(data)} onClick={() => dialog.set({ kind: 'many', choice: { package: '' } })}>
          <CheckCheck />
          {tr('Accept findings of a package')}
        </Button>
      }
      filters={
        <>
        <ScannerFilters />
        {/* By name reads A to Z; every other order puts the largest first. */}
        </>
      }
    >
      <Table>
        <TableHead>
          <SortCell column="pkg" name={tr('Package')} />
          {several && <SortCell column="scanner" name={tr('Scanner')} className={scannerHead} />}
          <SortCell column="version" name={updateHead(kinds)} className="w-36 max-sm:hidden wide:w-70" />
          <SortCell column="severity" name={tr('Severity')} className="w-28 max-mid:hidden" />
          <SortCell column="cves" name="CVEs" numeric className="w-19 max-sm:hidden" />
          <SortCell column="hosts" name={headOf(kinds)} numeric className="w-19 wide:w-28 wide:whitespace-normal" />
          <SortCell column="pending" name={tr('Awaiting review')} numeric className="w-22 max-sm:w-24 wide:w-35" />
          <SortCell column="critical" name={tr('Critical awaiting review')} numeric className="w-23 max-sm:hidden wide:w-48" />
          <SortCell column="kev" name={tr('KEV CVEs')} numeric className="w-19 max-desk:hidden wide:w-26" />
          <SortCell column="overdue" name={tr('Past due')} usual numeric className="w-23 max-sm:hidden" />
          <SortCell column="due" name={tr('Earliest due')} numeric className="w-33 max-desk:hidden" />
          <HeadCell className="w-32 max-wide:hidden"><span className="sr-only">{tr('Actions')}</span></HeadCell>
        </TableHead>
        <tbody>
          {list.items.map((p) => (
            <Row key={p.pkg} data-package={p.pkg} onClick={inRow(() => go('Vulnerabilities', { pkg: p.pkg, ...within }))}>
              <Cell className="font-semibold">
                <RowLink data-cut href={linkTo('Vulnerabilities', { pkg: p.pkg, ...within })} title={p.pkg}>{p.pkg}</RowLink>
                <SecondLine title={fixLine(p)}>{fixLine(p)}</SecondLine>
              </Cell>
              {several && <ScannerCell names={p.scanners} />}
              <FixVersion row={p} className="max-sm:hidden" />
              <Cell className="max-mid:hidden">
                <Severity of={p} />
              </Cell>
              <Cell numeric className="max-sm:hidden">{num(p.cves)}</Cell>
              <Cell numeric title={kindsText(p.kinds)}>{num(p.hosts)}</Cell>
              <Cell numeric>
                <Findings count={p.pending} filters={{ state: 'needs-review', pkg: p.pkg, ...within }} />
              </Cell>
              <Cell numeric className="max-sm:hidden">
                <Findings count={p.critical} filters={{ state: 'needs-review', severity: 'critical', pkg: p.pkg, ...within }} />
              </Cell>
              <Cell numeric className="max-desk:hidden">{p.kev ? <KevTag>{num(p.kev)}</KevTag> : '–'}</Cell>
              <Cell numeric className={cn('max-sm:hidden', p.overdue && 'text-late')}>
                <Findings count={p.overdue} filters={{ overdue: 'yes', pkg: p.pkg, ...within }} />
              </Cell>
              <Cell numeric data-late={p.due && p.due < today ? true : undefined} className={cn('max-desk:hidden', p.due && p.due < today && 'text-late')}>{p.due && p.due < today && <span className="sr-only">{tr('Past due')}{' '}</span>}{p.due ? shortDate(p.due) : '–'}</Cell>
              <Cell className="text-right max-wide:hidden">
                <Button variant="link" data-own data-accept={p.pkg} disabled={!!whyNot(p.pending)} title={whyNot(p.pending)} aria-label={tr('Accept findings of {pkg}', { pkg: p.pkg })} onClick={() => dialog.set({ kind: 'many', choice: { package: p.pkg, kind: kindOf(params.kind) } })}>
                  {tr('Accept')}
                </Button>
              </Cell>
            </Row>
          ))}
        </tbody>
      </Table>
    </ListPage>
  )
}
const kindOf = (kind = '') => (['host', 'image', 'app'].includes(kind) ? (kind as AssetKind) : undefined)
/** A number that opens exactly the findings it counts. */
const Findings = ({ count, filters }: { count: number; filters: Params }) =>
  count ? (
    <a data-slot="count" className="hover:text-action hover:underline" href={linkTo('Vulnerabilities', filters)}>
      {num(count)}
    </a>
  ) : (
    num(count)
  )
