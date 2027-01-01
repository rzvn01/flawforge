import { tr } from '@/lang'
import { useShown } from '@/navigation'
import { dialog } from '@/panels'
import { Button } from '@/parts/ui/button'
import { whyNotMany, whyNotWithin } from '@/parts/whyOff'
import { useData } from '@/queries'
import { kindsOf } from '@/scanners'
import type { Plan } from '@/types'

/** One decision for all that has no fix, for the hosts that the page is about. */
export function AcceptNoFix({ plan: { kind, kinds, noFix } }: { plan: Plan }) {
  const { params } = useShown()
  const whyNot = whyNotMany(useData(), noFix.pending) ?? whyNotWithin(params, kind)
  return (
    <Button data-action="many" disabled={!!whyNot} title={whyNot} onClick={() => dialog.set({ kind: 'many', choice: { noFix: true, group: params.group, team: params.team, kind: kindsOf(kinds).length > 1 ? kind : undefined } })}>
      {tr('Accept findings without a fix, up to Medium')}
    </Button>
  )
}
