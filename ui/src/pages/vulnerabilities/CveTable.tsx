import { tr } from '@/lang'
import { memo } from 'react'
import { cn } from '@/lib/cn'
import { isNarrowed } from '@/filters'
import { useShown } from '@/navigation'
import { DueDay, CveLink, DueCell, dueHead, HostsCell, KevTag, NoCveTag, RatedTag, ScannerCell, scannerHead, Score, Severity } from '@/parts/cells'
import { SortCell } from '@/parts/lists'
import { TakeButton } from '@/parts/TakenMark'
import { Cell, inRow, NoRows, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { NoMatch } from '@/parts/ListPage'
import { openCve, useData } from '@/queries'
import { onlyOne, countOfLevel, hasSeveral, headOf, kindsIn, manyOf, theScanners } from '@/scanners'
import type { CveRow } from '@/types'
import { linkToCve } from '@/address'
import { epssText, levelName, levels, num } from '@/words'

/** The severities from the worst to the least; "Unknown" only where there are findings without one. */
const worstFirst = (withUnknown: boolean) => (withUnknown ? [4, 3, 2, 1, 0] : [4, 3, 2, 1])
/** A phone has room for the worst one only, a window that is not wide for two. */
const onPhone = (severity: number) => (severity < 3 ? 'max-wide:hidden' : severity < 4 ? 'max-sm:hidden' : 'max-sm:w-18')

/** The column for "Unknown" takes the room of EPSS in a window that is not very wide. */
const epssAt = (withUnknown: boolean) => (withUnknown ? 'max-wide:hidden max-full:hidden' : 'max-wide:hidden')

export function CveTable({ rows }: { rows: CveRow[] }) {
  const { params } = useShown()
  const data = useData()
  const { severities } = data
  const kinds = kindsIn(data, params)
  const rated = tr('{x1} the CVE on its {kinds}', { x1: !onlyOne(data) ? tr('How the scanners rate') : tr('How {data} rates', { data: theScanners(data) }), kinds: manyOf(kinds) })
  const shownLevels = worstFirst(!!severities[0])
  // A filter in a heading that lets nothing through keeps the headings: that is where it is changed.
  const nothing = rows.length ? null : params.state === 'needs-review' && !isNarrowed(params, ['state', 'sort', 'direction']) ? <NoRows>{tr('Nothing is awaiting review here.')}</NoRows> : <NoMatch />
  if (nothing && !params.columns) return nothing
  return (
    <>
    <Table>
      <TableHead>
        <SortCell column="id" name={tr('CVE ID')} className="sm:w-56 desk:w-58" />
        <SortCell column="pkg" name={tr('Package')} className="max-sm:hidden" />
        {hasSeveral(data) && <SortCell column="scanner" name={tr('Scanner')} className={cn(scannerHead, besideFilters)} />}
        <SortCell column="severity" name={tr('Severity')} className="w-26 max-mid:hidden" />
        <SortCell column="score" name="CVSS" numeric className="w-15 sm:w-21" />
        <SortCell column="hosts" name={headOf(kinds)} numeric className={cn('w-17 sm:w-21 wide:w-31 wide:whitespace-normal', rows.some((r) => r.total < r.allHosts) && 'sm:w-29')} />
        {shownLevels.map((i) => (
          <SortCell key={i} column={levels[i] ?? ''} name={levelName(i)} numeric className={cn('w-18 wide:w-20', !i && 'w-20 wide:w-23', onPhone(i))} title={rated} />
        ))}
        <SortCell column="epss" name="EPSS" numeric className={cn('w-21', epssAt(!!severities[0]))} title={tr('Probability of exploitation in the next 30 days')} />
        <SortCell column="due" name={tr('Due')} numeric tail className={dueHead} />
      </TableHead>
      <tbody>
        {rows.map((row) => (
          <CveLine key={row.id} row={row} severities={shownLevels.join()} several={hasSeveral(data)} />
        ))}
      </tbody>
    </Table>
    {nothing}
    </>
  )
}

/** The filters stand beside this table, so a smaller window has no room for the scanners. The filter "All scanners" stays. */
const besideFilters = 'max-[1500px]:hidden'

/** Drawn again only when the CVE itself changed, so a list of 500 rows stays quick. */
const CveLine = memo(function CveLine({ row, severities, several }: { row: CveRow; severities: string; several: boolean }) {
  const { id, multiple, total, counts, epss, due, overdue } = row
  const pkg = row.pkg + (multiple ? ' ' + tr('+ more') : '')
  return (
    <Row data-cve={id} onClick={inRow(() => void openCve(id))}>
      <Cell className="font-medium">
        {/* The button stands beside both lines, and on a phone, where the first one needs all of the room, beside the second. */}
        <span data-lines className="relative block sm:pr-8">
          <RowLink href={linkToCve(id)}>{id}</RowLink>
          <NoCveTag id={id} />
              {row.kev && <KevTag />}
          <RatedTag level={row.rated} />
          <SecondLine className="pr-7" title={pkg}>
            {due && <DueDay due={due} late={!!overdue} />} {pkg}
          </SecondLine>
          <TakeButton row={row} className="absolute right-0 max-sm:-bottom-0.5 sm:top-1/2 sm:-translate-y-1/2" />
        </span>
      </Cell>
      <Cell data-cut className="text-muted max-sm:hidden" title={pkg}>{pkg}</Cell>
      {several && <ScannerCell names={row.scanners} className={besideFilters} />}
      <Cell className="max-mid:hidden">
        <Severity of={row} />
      </Cell>
      <Cell numeric>
        <Score of={row} />
      </Cell>
      <HostsCell n={total} all={row.allHosts} kinds={row.kinds} />
      {severities.split(',').map((level) => {
        const severity = Number(level)
        const n = counts[severity] ?? 0
        const what = countOfLevel(n, row.kinds, levelName(severity))
        return (
          <Cell key={level} data-column={levels[severity]} numeric className={onPhone(severity)}>
            {n ? (
              <CveLink id={id} severity={severity} data-own data-level={level} title={what} aria-label={tr('{what} for {id}', { what, id })} className={cn('-mx-1.5 rounded-xs px-1.5 hover:text-action hover:underline', severity === 4 && 'font-bold')}>
                {num(n)}
              </CveLink>
            ) : (
              <span className="text-faint">0</span>
            )}
          </Cell>
        )
      })}
      <Cell numeric className={epssAt(severities.endsWith('0'))}>{epssText(epss)}</Cell>
      <DueCell due={due} overdue={overdue} />
    </Row>
  )
})
