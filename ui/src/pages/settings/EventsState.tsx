import type { Settings } from '@/types'
import { momentWithYear } from '@/words'

/** How the sending of changes to the SIEM of EVENTS goes. Nothing without one. */
export function EventsState({ state }: { state: Settings['channels']['events'] }) {
  if (!state) return null
  return (
    <p role="status" className="mt-4 max-w-[110ch] text-muted">
      Events for a SIEM: {state.sent ? `it last took some on ${momentWithYear(state.sent)}.` : 'it has not taken any yet.'}
      {state.problem && ` The last try did not work: ${state.problem}`}
      {!!state.leftOut && ` Left out because they waited longer than 7 days: ${state.leftOut}.`}
    </p>
  )
}
