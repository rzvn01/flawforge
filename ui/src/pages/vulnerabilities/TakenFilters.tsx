import { tr } from '@/lang'
import { whyNoTake } from '@/parts/whyOff'
import { useData } from '@/queries'
import type { Counts } from './counts'
import { TickFilter } from './Facet'
import { FacetGroup } from './FacetGroup'

export const takenNames: Partial<Record<string, string>> = { me: tr('Assigned to me'), somebody: tr('Assigned'), nobody: tr('Unassigned') }

/** Who takes care of it. That is no decision, so it stands apart from the status. */
export function TakenFilters({ counts }: { counts: Counts }) {
  const off = whyNoTake(useData())
  return (
    <FacetGroup slot="taken" title={tr('Assignment')} names={['taken']}>
      {Object.entries(takenNames).map(([value, name]) => (
        <TickFilter key={value} name="taken" value={value} {...(value === 'me' && { count: counts.me, disabled: !!off, title: off })}>{name}</TickFilter>
      ))}
    </FacetGroup>
  )
}
