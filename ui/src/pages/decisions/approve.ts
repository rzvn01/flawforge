import * as api from '@/api'
import { stateName } from '@/decisions'
import { ask, notifyFailed, report } from '@/messages'
import { refresh, refreshAndTell } from '@/queries'
import type { DecisionRow, Summary } from '@/types'
import { countOf } from '@/scanners'
import { nameOf, personOf, plural, shortDate } from '@/words'
import { scopeText } from './scopeText'

let running = false
/** One press would put it into force for all its hosts, so the approver sees first what it is and why. */
export async function approveOne(e: DecisionRow, kinds: Summary['kinds']) {
  const end = e.expires ? `until ${shortDate(e.expires)}` : 'without an end date'
  const about = [e.severity && e.severity !== 'all' && `severity up to ${nameOf(e.severity)}`, e.kev && 'known to be exploited'].filter(Boolean).join(', ')
  const hosts = e.covered ?? e.count
  const now = e.before && `Until it is approved the decision is "${stateName(e.before.state)}"${e.before.expires ? ' until ' + shortDate(e.before.expires) : ''}.`
  const text = [`${scopeText(e, kinds)}${hosts ? ` (${countOf(hosts, kinds)})` : ''}${e.future ? ', and hosts that come later' : ''}, ${end}${about && '; ' + about}. Saved by ${personOf(e)}.`, now, e.reason ? 'Reason: ' + e.reason : 'No reason was given.'].filter(Boolean).join(' ')
  if (await ask({ title: `Approve "${stateName(e.state)}" for ${e.cve}?`, text, ok: 'Approve' })) await approve([e])
}

/** Put decisions into force that a colleague saved. The second click of a double click does nothing. */
export async function approve(items: DecisionRow[]) {
  if (running) return
  running = true
  try {
    await api.approve(items.map((e) => e.id))
  } catch (e) {
    if (!(e instanceof api.ConflictError)) return report(e)
    await refresh().catch(() => undefined)
    return notifyFailed('Someone approved or rejected it meanwhile. The list is up to date now.')
  } finally {
    running = false
  }
  await refreshAndTell(items.length === 1 ? 'Approved' : plural(items.length, 'decision') + ' approved')
}
