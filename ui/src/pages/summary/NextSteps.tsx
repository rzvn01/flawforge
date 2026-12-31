import { HostRows } from '@/parts/HostRows'
import { aboutSteps, PlanSteps } from '@/parts/PlanSteps'
import { SupportLines } from '@/parts/SupportLines'
import { SeverityGauge } from '@/parts/SeverityGauge'
import { Cell, HeadCell, Row, Table, TableHead } from '@/parts/ui/table'
import { countKinds, manyOf, placesText } from '@/scanners'
import { workText } from '@/noFix'
import { levelName, nameOf, num, plural, share, sum } from '@/words'
import { Part } from './Part'
import { onTimeText } from './texts'
import type { Kinds } from '@/types'
import type { Report } from './types'

/** The first steps of the patch plan and what is past due, as of today. */
export function NextSteps({ next, scope, kinds, accepted }: Pick<Report, 'next' | 'scope' | 'accepted'> & { kinds: Kinds }) {
  const { kind, steps, open, overdue, lateKinds, oldest, topHosts, support, work } = next
  const only = { ...(scope.kind !== 'all' && { [scope.kind]: scope.id }), ...(kind !== 'host' && { kind }) }
  const late = sum(overdue)
  return (
    <>
      <Part name="steps" title={steps.length === 3 ? 'Three updates to install first' : 'Updates to install first'} about={aboutSteps(kind, kinds)}>
        {steps.length ? <PlanSteps steps={steps} kind={kind} filters={only} /> : <p className="px-(--edge) pb-4 text-muted">No update with a known fixed version is waiting.</p>}
        {!!work?.open && <p data-slot="work" className="border-t px-(--edge) pt-2 text-[13px] text-muted">{workText(work)}</p>}
      </Part>
      <div className="grid desk:grid-cols-2 print:grid-cols-2">
        <Part name="late" title="Past due" about={late ? `${plural(late, 'open finding')} on ${placesText(lateKinds)}. The oldest is ${plural(oldest, 'day')} past due.` : onTimeText(sum(open), accepted)}>
          <Table>
            <TableHead>
              <HeadCell>Severity</HeadCell>
              <HeadCell numeric className="w-28 print:w-25">Open</HeadCell>
              <HeadCell numeric className="w-28 print:w-25">Past due</HeadCell>
              <HeadCell numeric className="w-18 max-sm:hidden print:table-cell">Share</HeadCell>
            </TableHead>
            <tbody>
              {[4, 3, 2, 1, 0].filter((i) => i || open[0] || overdue[0]).map((i) => (
                <Row key={i}>
                  <Cell>
                    <span className="inline-flex items-center gap-2">
                      <SeverityGauge severity={i} />
                      {levelName(i)}
                    </span>
                  </Cell>
                  <Cell numeric>{num(open[i] ?? 0)}</Cell>
                  <Cell numeric className={overdue[i] ? 'text-late' : undefined}>{num(overdue[i] ?? 0)}</Cell>
                  <Cell numeric className="max-sm:hidden print:table-cell">{share(overdue[i] ?? 0, open[i] ?? 0)}</Cell>
                </Row>
              ))}
            </tbody>
          </Table>
        </Part>
        <Part name="hosts" title={nameOf(manyOf(countKinds(topHosts))) + ' with most past-due findings'} beside>
          {topHosts.length ? <HostRows hosts={topHosts} criticalName="Critical awaiting review" /> : <p className="px-(--edge) pb-4 text-muted">Nothing is past due.</p>}
        </Part>
      </div>
      {!!support?.length && (
        <Part name="support" title="End of life">
          <div className="px-(--edge) pb-4">
            <SupportLines support={support} />
          </div>
        </Part>
      )}
    </>
  )
}
