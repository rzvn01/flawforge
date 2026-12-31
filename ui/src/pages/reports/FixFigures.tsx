import { cn } from '@/lib/cn'
import { Figure, figureRow } from '@/parts/Figure'
import { SeverityGauge } from '@/parts/SeverityGauge'
import { Cell, HeadCell, Row, Table, TableHead } from '@/parts/ui/table'
import { notFixedText } from '@/changes'
import type { Changes } from '@/types'
import { daysText, levelName, num, shortDate, share } from '@/words'
import { WeekColumns } from './WeekColumns'

/** The server sends a fraction. As a number of fixes it is exact again, so the share is that of the mails. */
const inTime = ({ fixed, ontime }: { fixed: number; ontime: number | null }) => Math.round((ontime ?? 0) * fixed)
const part = (of: { fixed: number; ontime: number | null } | undefined) => (of?.ontime == null ? '–' : share(inTime(of), of.fixed))

/** What was fixed: how much, how fast, and what came back. */
/** A year with three months of history is not a year in which nothing was fixed before. */
const Begins = ({ changes: { recorded, since } }: { changes: Changes }) => recorded && recorded > since ? (
  <p data-slot="history-begins" className="border-t px-(--edge) py-2 text-[13px] text-muted">The history begins on {shortDate(recorded)}: what happened before that day is not known here, and the figures count from then on.</p>
) : null

export function FixFigures({ changes }: { changes: Changes }) {
  const { fixed, reopened, ontime, medianDays, days } = changes
  const left = notFixedText(changes)
  return (
    <div id="remediation">
      <div className={cn(figureRow, 'desk:grid-cols-4')}>
        <Figure name="Fixed" value={num(fixed)} note={`findings in ${days} days${left && `. Not counted: ${left}`}`} />
        <Figure name="Fixed within deadline" value={part(changes)} note="of fixed findings" part={inTime(changes)} whole={ontime == null ? 0 : fixed} what="fixed within deadline" />
        <Figure name="Median time to fix" value={daysText(medianDays ?? null)} note="half of the fixes took this long or less" />
        <Figure name="Reopened" value={num(reopened)} note="came back after a fix" late={reopened > 0} />
      </div>
      <Begins changes={changes} />
      <div className="grid border-t desk:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
        <WeekColumns changes={changes} />
        <BySeverity changes={changes} />
      </div>
    </div>
  )
}

function BySeverity({ changes }: { changes: Changes }) {
  const unknown = changes.bySeverity[0]
  return (
    <section className="min-w-0 max-desk:border-t desk:border-l">
      <h3 className="px-(--edge) pt-3 pb-2 font-semibold">By severity</h3>
      <Table>
        <TableHead>
          <HeadCell className="w-21 sm:w-27">Severity</HeadCell>
          <HeadCell numeric>Fixed</HeadCell>
          <HeadCell numeric>Median time</HeadCell>
          <HeadCell numeric className="max-[480px]:hidden">Within deadline</HeadCell>
          <HeadCell numeric className="w-24 sm:w-26 full:w-30">Reopened</HeadCell>
        </TableHead>
        <tbody>
          {[4, 3, 2, 1, 0].filter((i) => i || unknown?.fixed || unknown?.reopened).map((i) => {
            const figures = changes.bySeverity[i]
            return (
              <Row key={i}>
                <Cell>
                  <span className="inline-flex items-center gap-2">
                    <span className="max-sm:hidden"><SeverityGauge severity={i} /></span>
                    {levelName(i)}
                  </span>
                </Cell>
                <Cell numeric>{num(figures?.fixed ?? 0)}</Cell>
                <Cell numeric>{daysText(figures?.medianDays ?? null)}</Cell>
                <Cell numeric className="max-[480px]:hidden">{part(figures)}</Cell>
                <Cell numeric>{num(figures?.reopened ?? 0)}</Cell>
              </Row>
            )
          })}
        </tbody>
      </Table>
    </section>
  )
}
