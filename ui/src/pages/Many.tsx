import { many, tr } from '@/lang'
import { rich, richMany } from '@/rich'
import { queryOptions, useSuspenseQuery } from '@tanstack/react-query'
import { Check, Plus, RotateCcw, Undo2 } from 'lucide-react'
import { linkTo } from '@/address'
import * as api from '@/api'
import { useTabTitle } from '@/lib/useTabTitle'
import { cameBack, endText, isGone } from '@/many'
import { notifyFailed, report } from '@/messages'
import { go, useShown } from '@/navigation'
import { dialog } from '@/panels'
import { FileLinks } from '@/parts/FileLinks'
import { FactList } from '@/parts/FactList'
import { PageHeader } from '@/parts/PageHeader'
import { LeftOut, SetCves } from '@/parts/SetParts'
import { Button } from '@/parts/ui/button'
import { Cell, HeadCell, inRow, NoRows, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { refresh, refreshAndTell, setQuery, useData } from '@/queries'
import type { DecisionSet, Summary } from '@/types'
import { momentWithYear, nameOf, num, plural, shortDate, personOf } from '@/words'
import { DecisionTabs } from './decisions/DecisionTabs'
import { readRows } from './decisions/readRows'
import { whyNoApproval, whyNotAll } from '@/parts/whyOff'

const stateText = (s: DecisionSet) => (s.ended ? endText(s.ended) : s.state === 'waiting' ? tr('Awaiting approval') : tr('In force'))
const accept = () => dialog.set({ kind: 'many' })
/** All of them, so that the table sorts and filters them itself. */
const allSetsQuery = queryOptions({ queryKey: ['sets'], queryFn: () => readRows(api.sets), meta: { page: true } })

/** Decisions for many findings at once, also those that have ended. */
export function Many() {
  const { params } = useShown()
  return params.id ? <OneSet id={params.id} /> : <Sets />
}

function Sets() {
  const data = useData()
  const { data: sets } = useSuspenseQuery(allSetsQuery)
  const off = whyNotAll(data)
  return (
    <>
      <PageHeader title={tr('Decisions')} about={tr('One decision for a fixed list of findings. Findings that appear later are not covered and await review.')}>
        <Button variant="primary" data-action="many" disabled={!!off} title={off} onClick={accept}>
          <Plus />
          {tr('Accept many findings')}
        </Button>
      </PageHeader>
      <DecisionTabs page="Many" />
      <section data-slot="list" className="flex min-w-0 flex-col border-t desk:min-h-0">
        <div id="results" className="flex min-w-0 flex-col desk:min-h-0">
          {!sets.length ? (
            <NoRows>{tr('No decision for many findings yet. Start here, on the page Packages, or in the page No fix available.')}</NoRows>
          ) : (
            <Table addressed>
              <TableHead>
                <HeadCell>{tr('What was chosen')}</HeadCell>
                <HeadCell className="w-52 max-sm:hidden">{tr('State')}</HeadCell>
                <HeadCell numeric className="w-26">{tr('Accepted now')}</HeadCell>
                <HeadCell numeric className="w-26 max-sm:hidden">{tr('When saved')}</HeadCell>
                <HeadCell numeric className="w-26 max-desk:hidden">{tr('Came back')}</HeadCell>
                <HeadCell className="w-44 max-mid:hidden">{tr('Saved by')}</HeadCell>
                <HeadCell className="w-32 max-desk:hidden">{tr('Ends')}</HeadCell>
              </TableHead>
              <tbody>
                {sets.map((s) => (
                  <Row key={s.id} data-set={s.id} onClick={inRow(() => go('Many', { id: s.id }))}>
                    <Cell className="font-medium">
                      <RowLink data-cut href={linkTo('Many', { id: s.id })} title={s.text}>{s.text}</RowLink>
                      <SecondLine title={stateText(s)}>{stateText(s)}, {personOf(s)}</SecondLine>
                    </Cell>
                    <Cell data-cut className="max-sm:hidden" title={stateText(s)}>{stateText(s)}</Cell>
                    <Cell numeric>{s.state === 'active' ? num(s.holds) : '–'}</Cell>
                    <Cell numeric className="max-sm:hidden">{num(s.count)}</Cell>
                    <Cell numeric className="max-desk:hidden">{num(cameBack(s.back))}</Cell>
                    <Cell data-cut className="max-mid:hidden" title={personOf(s, true)}>{personOf(s)}</Cell>
                    <Cell className="font-figures max-desk:hidden">{s.expires ? shortDate(s.expires) : tr('No end date')}</Cell>
                  </Row>
                ))}
              </tbody>
            </Table>
          )}
        </div>
      </section>
    </>
  )
}

function OneSet({ id }: { id: string }) {
  const data = useData()
  const { data: set } = useSuspenseQuery(setQuery(id))
  useTabTitle(set.text)
  const back = cameBack(set.back)
  const gone = isGone(set.back)
  const { approval, today, ended } = set
  const off = whyNotAll(data)
  return (
    <>
      <PageHeader title={set.text} from={{ page: 'Many', name: tr('For many findings') }} about={tr('{findings} of {CVEs} on {hosts}, saved {at}. It holds for these and for no others.', { findings: plural(set.count, 'finding'), CVEs: plural(set.cves, 'CVE'), hosts: plural(set.hosts, 'host'), at: momentWithYear(set.at) })}>
        <FileLinks url={api.exportUrl('decision-set.csv', { id })} label={tr('All {count} as', { count: num(set.count) })} title={tr('Every finding as it was then, and what became of it')} />
        <SetActions set={set} data={data} />
      </PageHeader>
      <section data-slot="set" className="grid gap-4 border-t px-(--edge) py-4">
        <FactList
          facts={[
            [tr('State'), <strong key="s" className="font-semibold">{stateText(set)}</strong>],
            ...(ended?.name || ended?.actor ? [[tr('Ended by'), `${personOf(ended, true)}${ended.reason ? `: ${ended.reason}` : ''}`] as [string, string]] : []),
            ...(set.state === 'active' ? [[tr('Accepted now'), `${plural(set.holds, 'finding')}${set.away ? many(set.away, '. {n} more is on a host that is not there now', '. {n} more are on hosts that are not there now') : ''}`] as [string, string]] : []),
            [tr('Decision'), tr('Risk accepted')],
            [tr('Reason'), set.reason],
            [tr('Owner'), set.owner],
            [tr('Saved by'), personOf(set, true)],
            ...(approval ? [[tr('Approved by'), `${personOf(approval, true)}, ${momentWithYear(approval.at)}${approval.same ? tr('. Both accounts have the same name or mail address') : ''}`] as [string, string]] : []),
            [tr('Ends at 00:00 UTC'), set.expires ? shortDate(set.expires) : tr('No end date')],
            [tr('Severity when saved'), data.levels.flatMap((level, i) => (set.bySeverity[i] ? [`${num(set.bySeverity[i])} ${nameOf(level)}`] : [])).reverse().join(', ')],
            ...(set.again ? [[tr('Goes on from'), <a key="a" className="underline underline-offset-3 hover:text-action" href={linkTo('Many', { id: set.again })}>{tr('an earlier decision')}</a>] as [string, React.ReactNode]] : []),
          ]}
        />
        <div data-slot="set-back">
          <h2 className="pb-1 text-base font-semibold">{tr('What it no longer covers')}</h2>
          {!back && !gone && <p className="text-muted">{tr('Nothing has changed since it was saved.')}</p>}
          {gone > 0 && <p>{richMany(gone, '{n} finding is no longer reported.', '{n} findings are no longer reported.', {  })}</p>}
          {back > 0 && (
            <>
              <p>{richMany(back, '{n} finding came back, and that is for good: each needs a new decision.', '{n} findings came back, and that is for good: each needs a new decision.', {  })}</p>
              <ul className="list-disc pl-5">
                {set.back.filter((b) => b.why !== 'gone').map((b) => (
                  <li key={b.why}>{num(b.count)}: {b.text}{b.at ? tr(', last noted {at}', { at: momentWithYear(b.at) }) : ''}</li>
                ))}
              </ul>
            </>
          )}
        </div>
        {set.state === 'active' && set.new == null && <p className="text-muted">{tr('Whether other findings fit the same choice cannot be said now: the lists of exploited CVEs are missing or too old.')}</p>}
        {set.new != null && (
          <p data-slot="set-new">
            {set.new === 0
              ? tr('No other finding fits the same choice now.')
              : many(set.new, '{n} other finding fits the same choice now and awaits review.', '{n} other findings fit the same choice now and await review.') + ' '}
            {set.new > 0 && (
              <Button variant="link" data-action="new" disabled={!!off} title={off} onClick={() => dialog.set({ kind: 'many', choice: set.choice, reason: set.reason })}>{richMany(set.new, 'Look at it', 'Look at them', {  })}</Button>
            )}
          </p>
        )}
        {today && (
          <div data-slot="set-today">
            <h2 className="pb-1 text-base font-semibold">{tr('What approving it accepts')}</h2>
            <table className="mb-2 text-left">
              <thead>
                <tr><th className="pr-8 font-medium text-muted">{tr('Severity')}</th><th className="pr-8 text-right font-medium text-muted">{tr('Asked for')}</th><th className="text-right font-medium text-muted">{tr('Today')}</th></tr>
              </thead>
              <tbody>
                {data.levels.map((level, i) => ({ level, asked: set.bySeverity[i] ?? 0, now: today.bySeverity[i] ?? 0 })).filter((l) => l.asked || l.now).reverse().map((l) => (
                  <tr key={l.level}><td className="pr-8">{nameOf(l.level)}</td><td className="pr-8 text-right font-figures">{num(l.asked)}</td><td className="text-right font-figures">{num(l.now)}</td></tr>
                ))}
                <tr><th className="pr-8 font-semibold">{tr('All')}</th><td className="pr-8 text-right font-figures font-semibold">{num(set.count)}</td><td className="text-right font-figures font-semibold">{num(today.count)}</td></tr>
              </tbody>
            </table>
            <p className="max-w-[90ch] text-muted">{rich('What no longer qualifies has fallen out, and nothing came in. {overdue} of these are past due today, and {overdueThen} will be when it ends.{x3}{x4}', { overdue: num(today.overdue), overdueThen: num(today.overdueThen), x3: today.criticalHosts > 0 && ' ' + many(today.criticalHosts, '{n} host of these is business-critical.', '{n} hosts of these are business-critical.'), x4: set.samePerson && ' ' + tr('You and the person who asks have the same name.') })}</p>
            {today.leftOut.length > 0 && <p><LeftOut left={today.leftOut} choice={set.choice} /></p>}
            <SetCves top={today.top} more={today.cves - today.top.length} on={today.topHosts} moreHosts={today.hosts - today.topHosts.length} />
          </div>
        )}
      </section>
    </>
  )
}

let running = false
function SetActions({ set, data }: { set: DecisionSet; data: Summary }) {
  const off = whyNotAll(data)
  // Ending one is possible during a pause too.
  const notEnd = whyNotAll({ user: data.user, stale: false })
  const print = set.today?.fingerprint
  const notApprove = off ?? whyNoApproval(data, set) ?? (print && set.today?.count ? undefined : tr('None of its findings qualifies any more'))
  /** The second click of a double click does nothing. */
  async function change(work: () => Promise<unknown>, text: string) {
    if (running) return
    running = true
    try {
      await work()
    } catch (e) {
      if (!(e instanceof api.ConflictError)) return report(e)
      await refresh().catch(() => undefined)
      return notifyFailed(e.message)
    } finally {
      running = false
    }
    await refreshAndTell(text)
  }
  // While it is in force, its findings have a decision, so nothing could be on the new list.
  const again = () => dialog.set({ kind: 'many', choice: set.choice, again: set.id, reason: set.reason })
  if (set.state === 'ended')
    return (
      <Button data-action="again" disabled={!!off} title={off} onClick={again}>
        <RotateCcw />
        {tr('Accept again')}
      </Button>
    )
  const verb = set.state === 'active' ? 'Revoke' : set.own ? 'Withdraw' : 'Reject'
  return (
    <>
      {set.undo && (
        <Button data-action="undo" onClick={() => void change(() => api.undoSet(set.id), tr('Undone'))}>
          <Undo2 />
          {tr('Undo')}
        </Button>
      )}
      <Button data-action="end" disabled={!!notEnd} title={notEnd} onClick={() => dialog.set({ kind: 'endset', set: { id: set.id, verb, holds: set.holds } })}>{tr(verb + ' all of it')}</Button>
      {set.state === 'waiting' && (
        <Button variant="primary" data-action="approve" disabled={!!notApprove} title={notApprove} onClick={() => print && void change(() => api.approveSet(set.id, print), tr('Approved'))}>{richMany(set.today?.count ?? 0, '{check}Approve {n} finding', '{check}Approve {n} findings', { check: <Check /> })}</Button>
      )}
    </>
  )
}
