import { many, tr } from '@/lang'
import * as api from '@/api'
import { stateName } from '@/decisions'
import { ask, notifyFailed, report } from '@/messages'
import { refresh, refreshAndTell } from '@/queries'
import type { DecisionRow, Summary } from '@/types'
import { countOf } from '@/scanners'
import { nameOf, personOf, shortDate } from '@/words'
import { scopeText } from './scopeText'

let running = false
/** One press would put it into force for all its hosts, so the approver sees first what it is and why. */
export async function approveOne(e: DecisionRow, kinds: Summary['kinds']) {
  const end = e.expires ? tr('until {expires}', { expires: shortDate(e.expires) }) : tr('without an end date')
  const about = [e.severity && e.severity !== 'all' && tr('severity up to {severity}', { severity: nameOf(e.severity) }), e.kev && tr('known to be exploited')].filter(Boolean).join(', ')
  const hosts = e.covered ?? e.count
  const now = e.before && tr('Until it is approved the decision is "{state}"{x2}.', { state: stateName(e.before.state), x2: e.before.expires ? ' ' + tr('until {expires}', { expires: shortDate(e.before.expires) }) : '' })
  const text = [tr('{e}{x2}{x3}, {end}{x5}. Saved by {e6}.', { e: scopeText(e, kinds), x2: hosts ? ` (${countOf(hosts, kinds)})` : '', x3: e.future ? tr(', and hosts that come later') : '', end, x5: about && '; ' + about, e6: personOf(e) }), now, e.reason ? tr('Reason: {reason}', { reason: e.reason }) : tr('No reason was given.')].filter(Boolean).join(' ')
  if (await ask({ title: tr('Approve "{state}" for {cve}?', { state: stateName(e.state), cve: e.cve }), text, ok: tr('Approve') })) await approve([e])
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
    return notifyFailed(tr('Someone approved or rejected it meanwhile. The list is up to date now.'))
  } finally {
    running = false
  }
  await refreshAndTell(items.length === 1 ? tr('Approved') : many(items.length, '{n} decision approved', '{n} decisions approved'))
}
