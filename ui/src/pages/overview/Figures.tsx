import { cn } from '@/lib/cn'
import { Figure, figureRow } from '@/parts/Figure'
import { useData } from '@/queries'
import { placesText } from '@/scanners'
import { besideFigure } from '@/unchecked'
import { num, share, sum } from '@/words'

/** The four figures that say where the fleet stands. Each opens what it counts. */
export function Figures() {
  const data = useData()
  const { total, totals, overdue, lateKinds, openBySeverity, critical, criticalKinds, fixed30, user } = data
  const pending = totals[0] ?? 0
  const open = sum(openBySeverity)
  return (
    <section data-slot="figures" className={cn(figureRow, 'rounded-control border', user.teamReader ? 'desk:grid-cols-3' : 'desk:grid-cols-4')}>
      <Figure href="/vulnerabilities?state=needs-review" name="Awaiting review" value={num(pending)} note={`findings, ${share(total - pending, total)} of all are reviewed`} lacks={besideFigure(data.unchecked, data.systemsUnknown)} />
      <Figure href="/vulnerabilities?overdue=yes" name="Past due" value={num(overdue)} note={`on ${placesText(lateKinds)}, ${share(open - overdue, open)} of open work is on time`} late={overdue > 0} />
      <Figure href="/vulnerabilities?state=needs-review&severity=critical" name="Critical awaiting review" value={num(critical)} note={'findings on ' + placesText(criticalKinds)} />
      {!user.teamReader && <Figure href="/reports/fixes?change=fixed" name="Fixed in 30 days" value={fixed30 == null ? '–' : num(fixed30)} note={fixed30 ? 'confirmed fixes' : 'no confirmed fixes yet'} />}
    </section>
  )
}
