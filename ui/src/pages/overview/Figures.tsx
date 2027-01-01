import { tr } from '@/lang'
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
      <Figure href="/vulnerabilities?state=needs-review" name={tr('Awaiting review')} value={num(pending)} note={tr('findings, {x1} of all are reviewed', { x1: share(total - pending, total) })} lacks={besideFigure(data.unchecked, data.systemsUnknown)} />
      <Figure href="/vulnerabilities?overdue=yes" name={tr('Past due')} value={num(overdue)} note={tr('on {lateKinds}, {x2} of open work is on time', { lateKinds: placesText(lateKinds), x2: share(open - overdue, open) })} late={overdue > 0} />
      <Figure href="/vulnerabilities?state=needs-review&severity=critical" name={tr('Critical awaiting review')} value={num(critical)} note={tr('findings on {criticalKinds}', { criticalKinds: placesText(criticalKinds) })} />
      {!user.teamReader && <Figure href="/reports/fixes?change=fixed" name={tr('Fixed in 30 days')} value={fixed30 == null ? '–' : num(fixed30)} note={fixed30 ? tr('confirmed fixes') : tr('no confirmed fixes yet')} />}
    </section>
  )
}
