import { tr } from '@/lang'
import { filterBy } from '@/filters'
import { cn } from '@/lib/cn'
import { useShown } from '@/navigation'
import { risksSet } from '@/risks'
import { useData } from '@/queries'
import { countOf } from '@/scanners'
import type { Counts } from './counts'
import { TickFilter } from './Facet'
import { FacetGroup } from './FacetGroup'

export const nothingOwned = tr('None of your teams is the default owner of anything here')
export const tooFewRisks = tr('Choose two or more of known exploited, past due and my teams first')

/** Counted for the filters of the list, so every number is what its click lists. */
export function RiskFilters({ counts }: { counts: Counts }) {
  const { feeds, myHosts, kinds } = useData()
  return (
    <FacetGroup slot="risk" title={tr('Risk')} names={['kev', 'overdue', 'mine']}>
      <TickFilter name="kev" count={counts.kev} disabled={!feeds.loaded} title={feeds.loaded ? tr('CVEs on the known exploited list of {x1}', { x1: { cisa: 'CISA', eu: tr('the EU'), both: tr('CISA or the EU') }[feeds.lists] }) : tr('The list of exploited CVEs is not loaded')}>
        {tr('Known exploited CVEs')}
      </TickFilter>
      <TickFilter name="overdue" count={counts.overdue} late={counts.overdue > 0} title={tr('Open findings past their remediation date')}>
        {tr('Past-due findings')}
      </TickFilter>
      <TickFilter name="mine" count={counts.mine} title={myHosts ? tr('Findings on the {myHosts} whose default owner is one of your teams', { myHosts: countOf(myHosts, kinds) }) : nothingOwned}>
        {kinds.image || kinds.app ? tr('Owned by my teams') : tr('On my teams\' hosts')}
      </TickFilter>
      <Match />
      <FeedNote />
    </FacetGroup>
  )
}
/** Whether one of the ticked filters is enough. */
function Match() {
  const { params } = useShown()
  const unusable = risksSet(params).length < 2 && !params.match
  return (
    <div role="group" aria-label={tr('How these filters go together')} data-slot="match" className="mx-2.5 mt-1.5 grid grid-cols-2 overflow-hidden rounded-control border border-line-strong text-xs">
      {([[undefined, tr('All of these'), tr('Lists only what fits every ticked filter')], ['any', tr('Any of these'), tr('Lists what fits at least one of the ticked filters')]] as const).map(([match, name, title]) => {
        const on = (params.match === 'any') === !!match
        return (
          <button key={name} type="button" data-match={match ?? 'all'} aria-pressed={on} disabled={unusable} title={unusable ? tooFewRisks : title} className={cn('h-7 disabled:opacity-50', on ? 'bg-action-soft font-semibold text-action' : 'text-muted enabled:hover:bg-hover')} onClick={() => filterBy({ match })}>
            {name}
          </button>
        )
      })}
    </div>
  )
}
function FeedNote() {
  const { loaded, error } = useData().feeds
  if (loaded && !error) return null
  return (
    <small className="px-2.5 pt-1 text-xs text-muted">
      {loaded ? tr('Exploit data could not be refreshed. Showing the last loaded data.') : error ? tr('The list of exploited CVEs could not be loaded.') + ' ' : tr('The list of exploited CVEs is not loaded.')}
      {!loaded && error && (
        <a className="text-action underline" href="/about">{tr('See why')}</a>
      )}
    </small>
  )
}
