import { tr } from '@/lang'
import { stateName } from '@/decisions'
import { countOf, theScanners } from '@/scanners'
import type { DecisionRow, Summary } from '@/types'
import { unreportedState } from '@/unreported'
import { shortDate } from '@/words'

interface Note {
  text: string
  look?: 'late' | 'waits'
}
/** The small text behind a decision: whether a fix is confirmed, what waits, or what kind of entry it is. */
export function noteFor(e: DecisionRow, data: Pick<Summary, 'justifications' | 'wazuh' | 'scanners' | 'kinds'>): Note | null {
  const { justifications } = data
  const why = e.justification && justifications[e.justification]
  if (e.active) {
    if (e.editWaiting) return { text: tr('Edit awaiting approval'), look: 'waits' }
    if (e.confirmed) return { text: tr('Confirmed by {data}', { data: theScanners(data) }) }
    if (e.unconfirmed) return { text: tr('Not confirmed on {unconfirmed}', { unconfirmed: countOf(e.unconfirmed, data.kinds) }), look: 'late' }
    if (e.state === unreportedState && !e.covered) return { text: tr('Covers nothing now') }
    if (e.state === 'fixed') return { text: tr('waiting for {data}', { data: theScanners(data) }) }
    return why ? { text: why } : null
  }
  if (!e.waiting) return { text: e.revokes ? (e.rejected ? tr('Rejection') : tr('Revocation')) : e.approves ? tr('Approval') : tr('Inactive') }
  if (e.outdated) return { text: tr('Its decision has ended'), look: 'late' }
  if (e.before) return { text: tr('Edit, now {state}{x2}', { state: stateName(e.before.state), x2: e.before.expires ? ' ' + tr('to {expires}', { expires: shortDate(e.before.expires) }) : '' }) }
  return { text: e.replaces ? tr('Edit#noun') : why || tr('New decision') }
}
