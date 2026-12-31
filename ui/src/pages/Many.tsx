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

const stateText = (s: DecisionSet) => (s.ended ? endText(s.ended) : s.state === 'waiting' ? 'Awaiting approval' : 'In force')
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
      <PageHeader title="Decisions" about="One decision for a fixed list of findings. Findings that appear later are not covered and await review.">
        <Button variant="primary" data-action="many" disabled={!!off} title={off} onClick={accept}>
          <Plus />
          Accept many findings
        </Button>
      </PageHeader>
      <DecisionTabs page="Many" />
      <section data-slot="list" className="flex min-w-0 flex-col border-t desk:min-h-0">
        <div id="results" className="flex min-w-0 flex-col desk:min-h-0">
          {!sets.length ? (
            <NoRows>No decision for many findings yet. Start here, on the page Packages, or in the page No fix available.</NoRows>
          ) : (
            <Table addressed>
              <TableHead>
                <HeadCell>What was chosen</HeadCell>
                <HeadCell className="w-52 max-sm:hidden">State</HeadCell>
                <HeadCell numeric className="w-26">Accepted now</HeadCell>
                <HeadCell numeric className="w-26 max-sm:hidden">When saved</HeadCell>
                <HeadCell numeric className="w-26 max-desk:hidden">Came back</HeadCell>
                <HeadCell className="w-44 max-mid:hidden">Saved by</HeadCell>
                <HeadCell className="w-32 max-desk:hidden">Ends</HeadCell>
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
                    <Cell className="font-figures max-desk:hidden">{s.expires ? shortDate(s.expires) : 'No end date'}</Cell>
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
      <PageHeader title={set.text} from={{ page: 'Many', name: 'For many findings' }} about={`${plural(set.count, 'finding')} of ${plural(set.cves, 'CVE')} on ${plural(set.hosts, 'host')}, saved ${momentWithYear(set.at)}. It holds for these and for no others.`}>
        <FileLinks url={api.exportUrl('decision-set.csv', { id })} label={`All ${num(set.count)} as`} title="Every finding as it was then, and what became of it" />
        <SetActions set={set} data={data} />
      </PageHeader>
      <section data-slot="set" className="grid gap-4 border-t px-(--edge) py-4">
        <FactList
          facts={[
            ['State', <strong key="s" className="font-semibold">{stateText(set)}</strong>],
            ...(ended?.name || ended?.actor ? [['Ended by', `${personOf(ended, true)}${ended.reason ? `: ${ended.reason}` : ''}`] as [string, string]] : []),
            ...(set.state === 'active' ? [['Accepted now', `${plural(set.holds, 'finding')}${set.away ? `. ${num(set.away)} more ${set.away === 1 ? 'is' : 'are'} on hosts that are not there now` : ''}`] as [string, string]] : []),
            ['Decision', 'Risk accepted'],
            ['Reason', set.reason],
            ['Owner', set.owner],
            ['Saved by', personOf(set, true)],
            ...(approval ? [['Approved by', `${personOf(approval, true)}, ${momentWithYear(approval.at)}${approval.same ? '. Both accounts have the same name or mail address' : ''}`] as [string, string]] : []),
            ['Ends at 00:00 UTC', set.expires ? shortDate(set.expires) : 'No end date'],
            ['Severity when saved', data.levels.flatMap((level, i) => (set.bySeverity[i] ? [`${num(set.bySeverity[i])} ${nameOf(level)}`] : [])).reverse().join(', ')],
            ...(set.again ? [['Goes on from', <a key="a" className="underline underline-offset-3 hover:text-action" href={linkTo('Many', { id: set.again })}>an earlier decision</a>] as [string, React.ReactNode]] : []),
          ]}
        />
        <div data-slot="set-back">
          <h2 className="pb-1 text-base font-semibold">What it no longer covers</h2>
          {!back && !gone && <p className="text-muted">Nothing has changed since it was saved.</p>}
          {gone > 0 && <p>{plural(gone, 'finding')} {gone === 1 ? 'is' : 'are'} no longer reported.</p>}
          {back > 0 && (
            <>
              <p>{plural(back, 'finding')} came back, and that is for good: each needs a new decision.</p>
              <ul className="list-disc pl-5">
                {set.back.filter((b) => b.why !== 'gone').map((b) => (
                  <li key={b.why}>{num(b.count)}: {b.text}{b.at ? `, last noted ${momentWithYear(b.at)}` : ''}</li>
                ))}
              </ul>
            </>
          )}
        </div>
        {set.state === 'active' && set.new == null && <p className="text-muted">Whether other findings fit the same choice cannot be said now: the lists of exploited CVEs are missing or too old.</p>}
        {set.new != null && (
          <p data-slot="set-new">
            {set.new === 0
              ? 'No other finding fits the same choice now.'
              : `${plural(set.new, 'other finding')} ${set.new === 1 ? 'fits' : 'fit'} the same choice now and ${set.new === 1 ? 'awaits' : 'await'} review. `}
            {set.new > 0 && (
              <Button variant="link" data-action="new" disabled={!!off} title={off} onClick={() => dialog.set({ kind: 'many', choice: set.choice, reason: set.reason })}>Look at {set.new === 1 ? 'it' : 'them'}</Button>
            )}
          </p>
        )}
        {today && (
          <div data-slot="set-today">
            <h2 className="pb-1 text-base font-semibold">What approving it accepts</h2>
            <table className="mb-2 text-left">
              <thead>
                <tr><th className="pr-8 font-medium text-muted">Severity</th><th className="pr-8 text-right font-medium text-muted">Asked for</th><th className="text-right font-medium text-muted">Today</th></tr>
              </thead>
              <tbody>
                {data.levels.map((level, i) => ({ level, asked: set.bySeverity[i] ?? 0, now: today.bySeverity[i] ?? 0 })).filter((l) => l.asked || l.now).reverse().map((l) => (
                  <tr key={l.level}><td className="pr-8">{nameOf(l.level)}</td><td className="pr-8 text-right font-figures">{num(l.asked)}</td><td className="text-right font-figures">{num(l.now)}</td></tr>
                ))}
                <tr><th className="pr-8 font-semibold">All</th><td className="pr-8 text-right font-figures font-semibold">{num(set.count)}</td><td className="text-right font-figures font-semibold">{num(today.count)}</td></tr>
              </tbody>
            </table>
            <p className="max-w-[90ch] text-muted">
              What no longer qualifies has fallen out, and nothing came in. {num(today.overdue)} of these are past due today, and {num(today.overdueThen)} will be when it ends.
              {today.criticalHosts > 0 && ` ${plural(today.criticalHosts, 'host')} of these ${today.criticalHosts === 1 ? 'is' : 'are'} business-critical.`}
              {set.samePerson && ' You and the person who asks have the same name.'}
            </p>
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
  const notApprove = off ?? whyNoApproval(data, set) ?? (print && set.today?.count ? undefined : 'None of its findings qualifies any more')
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
        Accept again
      </Button>
    )
  const verb = set.state === 'active' ? 'Revoke' : set.own ? 'Withdraw' : 'Reject'
  return (
    <>
      {set.undo && (
        <Button data-action="undo" onClick={() => void change(() => api.undoSet(set.id), 'Undone')}>
          <Undo2 />
          Undo
        </Button>
      )}
      <Button data-action="end" disabled={!!notEnd} title={notEnd} onClick={() => dialog.set({ kind: 'endset', set: { id: set.id, verb, holds: set.holds } })}>
        {verb} all of it
      </Button>
      {set.state === 'waiting' && (
        <Button variant="primary" data-action="approve" disabled={!!notApprove} title={notApprove} onClick={() => print && void change(() => api.approveSet(set.id, print), 'Approved')}>
          <Check />
          Approve {plural(set.today?.count ?? 0, 'finding')}
        </Button>
      )}
    </>
  )
}
