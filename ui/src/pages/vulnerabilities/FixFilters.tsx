import { tr } from '@/lang'
import { useShown } from '@/navigation'
import { noFixNames, reasonsOf } from '@/noFix'
import type { CveRow, List } from '@/types'
import { sum } from '@/words'
import { TickFilter } from './Facet'
import { FacetGroup } from './FacetGroup'

/** Whether an update removes a finding. The two exclude each other; the reasons open under the second. */
export function FixFilters({ risk }: { risk: List<CveRow>['risk'] }) {
  const { fix } = useShown().params
  if (!risk) return null
  const { noFix } = risk
  return (
    <FacetGroup slot="fixes" title={tr('Fix')} names={['fix']}>
      <TickFilter name="fix" value="yes" count={risk.fixable} title={tr('Findings that an update with a known version removes')}>
        {tr('Fix available')}
      </TickFilter>
      <TickFilter name="fix" value="no" count={sum(reasonsOf(noFix).map(([, n]) => n))} title={tr('Findings for which the scanner names no version that fixes them')}>
        {tr('No fix available')}
      </TickFilter>
      {fix && fix !== 'yes' && (
        <div className="flex flex-col pl-6">
          {Object.entries(noFixNames).map(([id, name]) => (
            <TickFilter key={id} name="fix" value={id} off="no" count={noFix[id] ?? 0}>{name}</TickFilter>
          ))}
        </div>
      )}
    </FacetGroup>
  )
}
