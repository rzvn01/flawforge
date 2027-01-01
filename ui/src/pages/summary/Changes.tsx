import { rich } from '@/rich'
import { many, tr } from '@/lang'
import { cn } from '@/lib/cn'
import { SeverityGauge } from '@/parts/SeverityGauge'
import { Cell, HeadCell, Row, Table, TableHead } from '@/parts/ui/table'
import { dayAndMonth, levelName, num, plural } from '@/words'
import { headOf, placesText } from '@/scanners'
import { useData } from '@/queries'
import { cveText, signed } from './texts'
import type { Causes, Moves, Report } from './types'

const orDash = (n: number | null) => (n == null ? '–' : num(n))
/** A narrow window has room for the two ends only; paper has room for all. */
const between = 'max-desk:hidden print:table-cell'
/** The figures above say the change too. */
const narrow = 'max-[420px]:hidden'

/** How the findings at the start became those at the end. */
export function Balance({ balance }: { balance: Report['balance'] }) {
  const { thenDay, nowDay, all } = balance
  const { kinds } = useData()
  const shown = [4, 3, 2, 1, 0].filter((i) => i || balance.levels[0]?.now || balance.levels[0]?.then)
  const line = (name: string, x: Moves, i?: number) => (
    <Row key={name} className={i == null ? 'font-semibold' : undefined}>
      <Cell>
        <span className="inline-flex items-center gap-2">
          {i != null && <SeverityGauge severity={i} />}
          {name}
        </span>
      </Cell>
      <Cell numeric>{orDash(x.then)}</Cell>
      <Cell numeric className={between}>{num(x.new)}</Cell>
      <Cell numeric className={between}>{num(x.reopened)}</Cell>
      <Cell numeric className={between}>{x.fixed ? '−' + num(x.fixed) : '0'}</Cell>
      <Cell numeric className={between}>{x.other == null ? '–' : signed(x.other)}</Cell>
      <Cell numeric>{orDash(x.now)}</Cell>
      <Cell numeric className={narrow}>{x.then == null || x.now == null ? '–' : signed(x.now - x.then)}</Cell>
    </Row>
  )
  return (
    <>
      <Table>
        <TableHead>
          <HeadCell className="w-29">{tr('Severity')}</HeadCell>
          <HeadCell numeric>{thenDay ? dayAndMonth(thenDay) : tr('Before')}</HeadCell>
          <HeadCell numeric className={between}>{tr('New')}</HeadCell>
          <HeadCell numeric className={between}>{tr('Came back')}</HeadCell>
          <HeadCell numeric className={between}>{tr('Fixed')}</HeadCell>
          <HeadCell numeric className={between}>{tr('Other')}</HeadCell>
          <HeadCell numeric>{nowDay ? dayAndMonth(nowDay) : tr('After')}</HeadCell>
          <HeadCell numeric className={narrow}>{tr('Change')}</HeadCell>
        </TableHead>
        <tbody>
          {shown.map((i) => balance.levels[i] && line(levelName(i), balance.levels[i], i))}
          {line(tr('All'), all)}
        </tbody>
      </Table>
      <p className={cn('px-(--edge) pt-2 text-[13px] text-muted', 'max-desk:hidden print:block')}>{rich('All findings, with and without a decision. New: first detected in this time and not lost with a host since. Other: {x1} that joined or left, findings that are no longer reported, those that got another severity, and fixes that do not count.{x2}{x3}', { x1: kinds.image || kinds.app ? tr('hosts, images and apps') : tr('hosts'), x2: kinds.image && ' ' + tr('A fix in an image counts once, also while older versions of it still have the finding.'), x3: all.other == null && ' ' + tr('A dash: the figures do not go back as far as the fixes.') })}</p>
    </>
  )
}

/** The packages behind most of the fixed or of the new findings. */
export function PackageCauses({ causes, none }: { causes: Causes; none: string }) {
  const { packages, more, moreFindings } = causes
  const { kinds } = useData()
  if (!packages.length) return <p className="px-(--edge) pb-4 text-muted">{none}</p>
  return (
    <>
      <Table>
        <TableHead>
          <HeadCell>{tr('Package')}</HeadCell>
          <HeadCell numeric className="w-24 print:w-17">{tr('Critical#count')}</HeadCell>
          <HeadCell numeric className="w-24 print:w-17">{tr('Findings')}</HeadCell>
          <HeadCell numeric className="w-21 max-sm:hidden wide:w-28 print:table-cell print:w-15 wide:whitespace-normal">{headOf(kinds)}</HeadCell>
        </TableHead>
        <tbody>
          {packages.map((p) => {
            const name = p.pkg || tr('Package not recorded')
            const second = `${placesText(p.kinds)}, ${cveText(p)}`
            return (
              <Row key={name} data-package={name}>
                <Cell className="py-1">
                  <span data-cut title={name} className="block truncate font-medium">{name}</span>
                  <small data-cut title={second} className="block truncate text-xs text-muted print:whitespace-normal">
                    <span className="sm:hidden print:hidden">{placesText(p.kinds)}, </span>
                    {cveText(p)}
                  </small>
                </Cell>
                <Cell numeric>{num(p.critical)}</Cell>
                <Cell numeric>{num(p.findings)}</Cell>
                <Cell numeric title={placesText(p.kinds)} className="max-sm:hidden print:table-cell">{num(p.hosts)}</Cell>
              </Row>
            )
          })}
        </tbody>
      </Table>
      {more > 0 && (
        <p className="border-t px-(--edge) pt-2 text-[13px] text-muted">{rich('And {packages} with {findings}.', { packages: many(more, '{n} more package', '{n} more packages'), findings: plural(moreFindings, 'finding') })}</p>
      )}
    </>
  )
}
