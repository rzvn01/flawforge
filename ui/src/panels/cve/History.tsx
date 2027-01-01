import { tr } from '@/lang'
import { rich } from '@/rich'
import { dialog } from '@/panels'
import { Button } from '@/parts/ui/button'
import { whyNoReview } from '@/parts/whyOff'
import { decides, stateName } from '@/decisions'
import type { CveDetail, PastDecision } from '@/types'
import { nameOf, num, savedBy, shortDate } from '@/words'
import { openText, scopeText } from '@/pages/decisions/scopeText'
import { useData } from '@/queries'
import { countOf } from '@/scanners'
import { More, Quiet } from '@/parts/More'

/** Every decision on this CVE, the latest first. */
export function History({ cve, history }: { cve: CveDetail; history: PastDecision[] }) {
  const data = useData()
  const { kinds, user } = data
  const off = whyNoReview(data)
  const ofHosts = (e: PastDecision) => e.scope === 'host' || e.scope === 'selection'
  const sameHosts = (e: PastDecision) => cve.hosts.filter((h) => e.same?.includes(h.id))
  const whyNotAgain = (e: PastDecision) => off ?? (ofHosts(e) && !sameHosts(e).length ? tr('None of its hosts has this vulnerability any more') : undefined)
  /** Opens the form with what an ended decision said. The end is a new one: the old one is over. */
  function again(e: PastDecision) {
    const hosts = sameHosts(e)
    dialog.set({ kind: 'review', cve, how: !ofHosts(e) ? 'scope' : hosts.length === 1 ? 'host' : 'selection', hosts, rule: !!e.future, terms: { state: e.state, reason: e.reason ?? '', ...(e.justification && { justification: e.justification }) } })
  }
  const waits = history.some((e) => e.status === 'awaiting-approval')
  return (
    <More
      id="history"
      title={
        <span>{rich('Decision history ({length}){x2}', { length: history.length, x2: waits && <span className="ml-2 text-[13px] text-action">{tr('Awaiting approval')}</span> })}</span>
      }
    >
      {!history.length && <Quiet>{tr('No decisions recorded for this CVE.')}</Quiet>}
      {history.map((e) => (
        <article key={e.id} className="border-b py-2 first:pt-0 last:border-b-0">
          <p className="flex flex-wrap justify-between gap-x-4">
            <strong className="font-semibold">{stateName(e.state)}</strong>
            <small className="text-xs text-muted">
              {nameOf(e.status)}, {savedBy(e)}
            </small>
          </p>
          <p className="text-[13px] text-muted">
            {[e.owner && tr('Owner {owner}', { owner: e.owner }), scopeText(e, kinds), openText(e), nameOf(e.severity ?? ''), e.future && tr('Rule'), e.expires && tr('expires {expires}', { expires: shortDate(e.expires) })].filter(Boolean).join(', ')}
          </p>
          {e.reason && <p className="break-words">{e.reason}</p>}
          {!!e.names?.length && (
            <details className="text-[13px]">
              <summary className="text-action hover:underline">{countOf(e.covered ?? e.names.length, kinds)}</summary>
              {e.names.join(', ')}
              {(e.covered ?? 0) > e.names.length && ' ' + tr('and {x1} more', { x1: num((e.covered ?? 0) - e.names.length) })}
            </details>
          )}
          {!e.names?.length && !!e.covered && <p className="text-[13px] text-muted">{countOf(e.covered, kinds)}</p>}
          {e.status === 'active' && decides(user) && (
            <Button variant="link" data-action="revoke-here" disabled={!!off} title={off} onClick={() => dialog.set({ kind: 'revoke', decision: e })}>{tr('Revoke')}</Button>
          )}
          {['revoked', 'expired', 'ended'].includes(e.status) && decides(user) && (
            <Button variant="link" data-action="decide-again" disabled={!!whyNotAgain(e)} title={whyNotAgain(e) ?? (ofHosts(e) ? tr('Opens the form with this decision, for {length}. Nothing is saved yet', { length: countOf(sameHosts(e).length, kinds) }) : tr('Opens the form with this decision. You choose the hosts. Nothing is saved yet'))} onClick={() => again(e)}>{tr('Decide this again')}</Button>
          )}
        </article>
      ))}
    </More>
  )
}
