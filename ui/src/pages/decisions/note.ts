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
    if (e.editWaiting) return { text: 'Edit awaiting approval', look: 'waits' }
    if (e.confirmed) return { text: 'Confirmed by ' + theScanners(data) }
    if (e.unconfirmed) return { text: `Not confirmed on ${countOf(e.unconfirmed, data.kinds)}`, look: 'late' }
    if (e.state === unreportedState && !e.covered) return { text: 'Covers nothing now' }
    if (e.state === 'fixed') return { text: 'waiting for ' + theScanners(data) }
    return why ? { text: why } : null
  }
  if (!e.waiting) return { text: e.revokes ? (e.rejected ? 'Rejection' : 'Revocation') : e.approves ? 'Approval' : 'Inactive' }
  if (e.outdated) return { text: 'Its decision has ended', look: 'late' }
  if (e.before) return { text: `Edit, now ${stateName(e.before.state)}${e.before.expires ? ' to ' + shortDate(e.before.expires) : ''}` }
  return { text: e.replaces ? 'Edit' : why || 'New decision' }
}
