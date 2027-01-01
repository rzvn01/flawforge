import { tr } from '@/lang'
import { rich } from '@/rich'
import { useSuspenseQuery } from '@tanstack/react-query'
import { useEffect } from 'react'
import { linkToCve } from '@/address'
import * as api from '@/api'
import { stateName } from '@/decisions'
import { notify, report } from '@/messages'
import { correctAddress, useShown, where } from '@/navigation'
import { dialog } from '@/panels'
import { ListPager } from '@/parts/ListPage'
import { PageHeader } from '@/parts/PageHeader'
import { Button } from '@/parts/ui/button'
import { NoRows } from '@/parts/ui/table'
import { client, detailQuery, refresh, requestsQuery, useData } from '@/queries'
import type { ExceptionRequest } from '@/types'
import { momentWithYear, shortDate, personOf } from '@/words'
import { DecisionTabs } from './decisions/DecisionTabs'
import { whyNotAll } from '@/parts/whyOff'

/** The longest reason that a decision takes. */
const mostReason = 1000

/** Opens the normal decision form with what was asked for. The analyst decides there as always, and the request gets the decision as its answer. */
async function decide(r: ExceptionRequest) {
  const cve = await client.query({ ...detailQuery(r.cve), staleTime: 0 })
  const wanted = new Set(r.hosts.map((h) => h.id))
  const hosts = cve.hosts.filter((h) => wanted.has(h.id))
  if (!hosts.length) return notify(tr('None of these hosts has this vulnerability any more. Decline the request and say so.'))
  dialog.set({
    kind: 'review',
    cve,
    how: hosts.length === 1 ? 'host' : 'selection',
    hosts,
    rule: false,
    terms: { state: 'risk-accepted', reason: r.reason.slice(0, mostReason), expires: r.until },
    saved: (id) => {
      if (!id) return
      void api.answerRequest({ id: r.id, decision: id }).then(refresh, report)
    },
  })
}

function answerText({ answer }: ExceptionRequest) {
  if (!answer) return tr('No answer yet.')
  if (answer.refused) return tr('Declined: {x1}', { x1: (answer.reason ?? '') })
  if (!answer.state) return tr('Answered. The page of the vulnerability shows what holds for your hosts now.')
  const until = answer.expires ? ' ' + tr('until {expires}', { expires: shortDate(answer.expires) }) : ''
  const what = `${stateName(answer.state)}${until}`
  if (answer.now === 'rejected') return tr('Rejected by the second person who has to approve: {what} is not in force. The finding stays as it was.', { what })
  if (answer.now === 'waiting') return tr('Not in force yet: {what} waits for the approval of a second person.', { what })
  if (answer.now === 'ended') return tr('It was decided: {what}. That decision is not in force any more.', { what })
  return tr('Decided: {what}. The page of the vulnerability shows what holds now.', { what })
}

/** Requests for an exception: all of them for people who decide, and the own ones for everybody else. */
export function Requests() {
  const data = useData()
  const { number, rows } = useShown()
  const { data: list } = useSuspenseQuery(requestsQuery({ params: {}, number, rows }))
  useEffect(() => {
    if (list.number !== number && where.get().number === number) correctAddress({ number: list.number })
  }, [list.number, number])
  // During a pause the server still sends all of them to people who decide.
  const { edit } = data.user
  const paused = whyNotAll(data)
  const about = edit
    ? tr('People who can only read ask here for an exception. A request changes nothing about a finding. Decide opens the normal decision form filled in, and you decide with your own rights; or decline with a reason.')
    : tr('Your requests for an exception, and the answers. A request changes nothing about a finding until someone decides.')
  const none = edit ? tr('No exception has been requested.') : data.askExceptions ? tr('You have asked for nothing yet. Open a vulnerability and choose Request an exception.') : tr('Exception requests are turned off. An administrator can turn them on under Settings, General. Until then, ask an analyst.')
  return (
    <>
      <PageHeader title={tr('Decisions')} about={about} />
      <DecisionTabs page="Requests" />
      <section data-slot="list" className="flex min-w-0 flex-col border-t desk:min-h-0">
        <div id="results" className="flex min-w-0 flex-col desk:min-h-0 desk:overflow-auto">
          {!list.total ? (
            <NoRows>{none}</NoRows>
          ) : (
            <ul aria-label={tr('Requests')}>
              {list.items.map((r) => (
                <li key={r.id} data-request={r.id} className="grid min-w-0 gap-1 border-b px-(--edge) py-3">
                  <h2 className="min-w-0 font-semibold wrap-anywhere">
                    <a className="hover:text-action hover:underline" href={linkToCve(r.cve)}>{r.cve}</a>
                    {r.hosts.length > 0 && ' ' + tr('on {x1}', { x1: r.hosts.map((h) => h.name).join(', ') })}
                  </h2>
                  <p className="text-muted">{rich('Asked {x1}{at}, wished until {until}', { x1: edit && (r.name || r.actor) ? tr('by {r}', { r: personOf(r) }) + ' ' : '', at: momentWithYear(r.at), until: shortDate(r.until) })}</p>
                  <p className="min-w-0 whitespace-pre-wrap wrap-anywhere">{r.reason}</p>
                  {r.answer || !edit ? (
                    <p data-slot="answer" className="min-w-0 whitespace-pre-wrap wrap-anywhere">
                      <span className="font-semibold">{answerText(r)}</span>
                      {r.answer && (
                        <span className="text-muted">
                          {' '}
                          {edit && (r.answer.name || r.answer.actor) ? `${personOf(r.answer)}, ` : ''}
                          {momentWithYear(r.answer.at)}
                        </span>
                      )}
                    </p>
                  ) : (
                    <div className="flex flex-wrap gap-2 pt-1">
                      <Button variant="primary" data-action="decide" disabled={!!paused} title={paused} onClick={() => void decide(r).catch(report)}>
                        {tr('Decide')}
                      </Button>
                      <Button data-action="refuse" onClick={() => dialog.set({ kind: 'refuse', request: r })}>
                        {tr('Decline')}
                      </Button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
          <ListPager list={list} />
        </div>
      </section>
    </>
  )
}
