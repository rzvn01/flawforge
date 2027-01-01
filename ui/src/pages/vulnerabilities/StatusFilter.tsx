import { many, tr } from '@/lang'
import { stateName } from '@/decisions'
import { filterBy } from '@/filters'
import { cn } from '@/lib/cn'
import { useShown } from '@/navigation'
import { useData } from '@/queries'
import { aScanner } from '@/scanners'
import { signedOut, whyName } from '@/unreported'
import { num, plural, share, sum } from '@/words'
import type { Counts } from './counts'
import { facetCount, facetLook, TickFilter } from './Facet'
import { FacetGroup } from './FacetGroup'

/** The status is one choice out of a list. */
export function StatusFilter({ narrowed, counts }: { /** The list is not of all findings. */ narrowed: boolean; counts: Counts }) {
  const data = useData()
  const { params } = useShown()
  const all = sum(counts.states)
  const choices = [{ state: '', n: all }, ...data.states.map((state, i) => ({ state, n: counts.states[i] ?? 0 }))]
  return (
    <FacetGroup slot="status" title={tr('Status')} names={['state', 'unconfirmed', 'unreported', 'why']}>
      {choices.map(({ state, n }) => {
        const chosen = (params.state ?? '') === state
        return (
          <button
            key={state}
            type="button"
            data-slot="facet"
            data-facet="state"
            data-value={state}
            aria-pressed={chosen}
            disabled={!!state && !n && !chosen}
            title={`${plural(n, 'finding')}, ${all ? share(n, all) : '0%'}`}
            className={cn(facetLook, 'aria-pressed:bg-action-soft aria-pressed:font-semibold')}
            // Choosing the same status again changes nothing.
            onClick={() => chosen || filterBy({ state })}
          >
            {state ? stateName(state) : tr('All findings')}
            <b className={cn(facetCount, 'font-normal', chosen && 'text-ink')}>{num(n)}</b>
          </button>
        )
      })}
      <TickFilter name="unconfirmed" count={counts.unconfirmed} late={counts.unconfirmed > 0} title={many(data.fixVerifyDays, 'Marked as fixed, but {data} still reports them after {n} day', 'Marked as fixed, but {data} still reports them after {n} days', { data: aScanner(data) })}>
        {tr('Fix not confirmed')}
      </TickFilter>
      <TickFilter name="unreported" count={counts.unreported} title={tr('No scanner reports them any more, but nothing proves a fix')}>
        {tr('No longer reported')}
      </TickFilter>
      <TickFilter name="why" value={signedOut} count={counts.unlisted} title={tr('Their program is not in the list of its host any more, which does not prove that it was removed')}>
        {whyName(signedOut)}
      </TickFilter>
      {data.fixed30 != null && !narrowed && (
        <a className={cn(facetLook, 'text-muted hover:bg-hover')} data-slot="facet" data-facet="fixed" href="/reports/fixes?change=fixed" title={tr('Findings whose fix was confirmed in the last 30 days')}>
          <span className="min-w-0 truncate">{tr('Fixed, 30 days')}</span>
          <b className={cn(facetCount, 'font-normal')}>{num(data.fixed30)}</b>
        </a>
      )}
    </FacetGroup>
  )
}
