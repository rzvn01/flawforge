import { many, tr } from '@/lang'
import { rich } from '@/rich'
import { Cell, HeadCell, Row, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { daysText, num, share, shortDate } from '@/words'
import { Part } from './Part'
import type { RepairRow, Report } from './types'

const AGES = [tr('≤30 days'), '31–90', '91–180', tr('>180 days')]

/** How long repairs took, how many were in time, and how old the open findings are. */
export function Repairs({ repairs, first }: { repairs: NonNullable<Report['repairs']>; first: string }) {
  const { from, levels, teams, cameBack, unproven, gone, decided, marked } = repairs
  return (
    <>
      <Part name="time-to-fix" title={tr('Time to fix')} about={tr('Days from first detection to fix. A fix counts when it has a proof and its finding did not come back in this period. 90% of fixes took no longer than the 90th percentile.')}>
        {from == null ? (
          <p className="px-(--edge) pb-1 text-[13px]">{tr('Not known: the history does not reach into this period.')}</p>
        ) : (
          <>
            {from > first && <p className="px-(--edge) pb-1 text-[13px] text-muted">{rich('The history is shorter than the period: these fixes are counted from {from}.', { from: shortDate(from) })}</p>}
            <Times name={tr('Severity')} rows={levels} />
            {teams.length > 0 && <Times name={tr('Owner team')} rows={teams} />}
          </>
        )}
        <p className="px-(--edge) pt-2 text-[13px] text-muted">{rich('Not counted as fixed{x1}{x2}. Closed by a decision today: {decided}, of them marked as fixed by a person: {marked}.', { x1: from != null && tr(': {cameBack} found again later, {unproven} without a record of what was seen, {x3} no longer reported', { cameBack: num(cameBack), unproven: num(unproven), x3: num(gone ?? 0) }), x2: from == null && ' ' + tr('here'), decided: num(decided), marked: num(marked) })}</p>
      </Part>
      <Part name="ages" title={tr('Age of open findings today')} about={tr('Days since a finding was first detected.')}>
        <Ages name={tr('Severity')} rows={levels} />
        {teams.length > 0 && <Ages name={tr('Owner team')} rows={teams} />}
      </Part>
    </>
  )
}

/**
 * A phone has room for the two times only: the number of fixes and the share in time stand under the name there.
 * The long heading always takes two lines there. In a look with bolder headings it would break by itself, and the
 * rows would stand lower than in the other looks.
 */
const Times = ({ name, rows }: { name: string; rows: RepairRow[] }) => (
  <Table>
    <TableHead>
      <HeadCell className="w-[44%] sm:w-48">{name}</HeadCell>
      <HeadCell numeric className="max-sm:hidden" title={tr('Fixes in this period with a proof, whose finding did not come back')}>{tr('Fixes')}</HeadCell>
      <HeadCell numeric title={tr('Half of the fixes took at most this many days')}>{tr('Median')}</HeadCell>
      <HeadCell numeric title={tr('9 of 10 fixes took at most this many days')}>
        {tr('90th')}
        <br className="sm:hidden" />{' '}{tr('percentile')}
      </HeadCell>
      <HeadCell numeric className="max-sm:hidden" title={tr('Share of the fixes that came within the deadline')}>{tr('Within deadline')}</HeadCell>
    </TableHead>
    <tbody>
      {rows.map((r) => {
        const fixes = many(r.fixes, '{n} fix', '{n} fixes')
        return (
          <Row key={r.name}>
            <Cell>
              <span data-cut className="block truncate" title={r.name}>{r.name}</span>
              <SecondLine title={r.fixes ? tr('{fixes}, {inTime} of {fixes3} within the deadline', { fixes, inTime: num(r.inTime), fixes3: num(r.fixes) }) : fixes}>
                {fixes}
                {r.fixes > 0 && tr(', {inTime} in time', { inTime: share(r.inTime, r.fixes) })}
              </SecondLine>
            </Cell>
            <Cell numeric className="max-sm:hidden">{num(r.fixes)}</Cell>
            <Cell numeric>{r.median == null ? '–' : daysText(r.median)}</Cell>
            <Cell numeric>{r.p90 == null ? '–' : daysText(r.p90)}</Cell>
            <Cell numeric className="max-sm:hidden" title={r.fixes ? tr('{inTime} of {fixes}', { inTime: num(r.inTime), fixes: num(r.fixes) }) : undefined}>
              {r.fixes ? share(r.inTime, r.fixes) : '–'}
            </Cell>
          </Row>
        )
      })}
    </tbody>
  </Table>
)

const Ages = ({ name, rows }: { name: string; rows: RepairRow[] }) => (
  <Table>
    <TableHead>
      <HeadCell className="w-29 sm:w-48">{name}</HeadCell>
      {AGES.map((age) => (
        <HeadCell key={age} numeric>
          {age}
        </HeadCell>
      ))}
    </TableHead>
    <tbody>
      {rows.map((r) => (
        <Row key={r.name}>
          <Cell title={r.name}>{r.name}</Cell>
          {r.ages.map((n, i) => (
            <Cell key={AGES[i]} numeric>
              {num(n)}
            </Cell>
          ))}
        </Row>
      ))}
    </tbody>
  </Table>
)
