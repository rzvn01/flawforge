import { rich } from '@/rich'
import { tr } from '@/lang'
import { cn } from '@/lib/cn'
import type { Changes } from '@/types'
import { dayAndMonth, num, shortDate } from '@/words'
import { weeksOf } from './weeks'

/** Fixed findings per week; reopened ones are named in the tooltip of each column. */
export function WeekColumns({ changes }: { changes: Changes }) {
  const weeks = weeksOf(changes)
  const most = Math.max(1, ...weeks.map((w) => w.fixed))
  const many = weeks.length > 10
  /** Many columns name every other week, counted from the latest, and a phone every fourth, with room for "this week". */
  const nameLook = (i: number) => {
    const back = weeks.length - 1 - i
    return many && cn(back % 2 && 'invisible', (back % 4 || back === 4) && 'max-sm:invisible')
  }
  return (
    <section className="min-w-0 px-(--edge) pt-3 pb-3">
      <h3 className="font-semibold">{tr('Fixed per week')}</h3>
      <p className="pb-2 text-[13px] text-muted">{rich('Whole weeks, Monday to Sunday; the last bar is this week so far.{x1}', { x1: changes.days > 182 && ' ' + tr('At most the last 26 weeks.') })}</p>
      {!weeks.length ? (
        <p className="py-8 text-muted">{tr('No fixes recorded in this period.')}</p>
      ) : (
        <ol className="flex h-44 items-end gap-1">
          {weeks.map((w, i) => (
            <li key={w.week} className="flex h-full min-w-0 flex-1 flex-col items-center justify-end" title={tr('Week of {week}{x2}: {fixed} fixed, {reopened} reopened', { week: shortDate(w.week), x2: w.soFar ? ' ' + tr('(so far)') : '', fixed: num(w.fixed), reopened: num(w.reopened) })}>
              <b className={cn('font-figures text-xs font-medium text-muted', many && 'max-wide:sr-only')}>{num(w.fixed)}</b>
              <i aria-hidden="true" data-slot="bar" className={cn('mt-0.5 w-full max-w-6 shrink-0 rounded-t-[3px] bg-action', w.soFar && 'opacity-45')} style={{ height: `${Math.max(2, (w.fixed / most) * 75)}%` }} />
              <small className={cn('mt-1 text-[11px] whitespace-nowrap text-muted', nameLook(i), w.soFar && 'max-sm:self-end')}>{w.soFar ? tr('this week') : dayAndMonth(w.week)}</small>
            </li>
          ))}
        </ol>
      )}
    </section>
  )
}
