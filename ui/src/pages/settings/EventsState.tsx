import { rich } from '@/rich'
import { tr } from '@/lang'
import type { Settings } from '@/types'
import { momentWithYear } from '@/words'

/** How the sending of changes to the SIEM of EVENTS goes. Nothing without one. */
export function EventsState({ state }: { state: Settings['channels']['events'] }) {
  if (!state) return null
  return (
    <p role="status" className="mt-4 max-w-[110ch] text-muted">{rich('Events for a SIEM: {x1}{x2}{x3}', { x1: state.sent ? tr('it last took some on {sent}.', { sent: momentWithYear(state.sent) }) : tr('it has not taken any yet.'), x2: state.problem && ' ' + tr('The last try did not work: {problem}', { problem: state.problem }), x3: !!state.leftOut && ' ' + tr('Left out because they waited longer than 7 days: {leftOut}.', { leftOut: state.leftOut }) })}</p>
  )
}
