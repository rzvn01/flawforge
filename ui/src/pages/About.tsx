import { rich, richMany } from '@/rich'
import { many, tr } from '@/lang'
import { useSuspenseQuery } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { PageHeader } from '@/parts/PageHeader'
import { whyNotAdmin } from '@/parts/whyOff'
import { FactList } from '@/parts/FactList'
import { aboutQuery, useData } from '@/queries'
import { aOneOf, aScanner, hasSeveral, onlyWazuh, placesText } from '@/scanners'
import type { About as AboutData, FeedPart, Summary } from '@/types'
import { momentWithYear, nameOf, num, plural, shortDate } from '@/words'
import { FeedUpload } from './about/FeedUpload'

/** What this instance reads, how current it is and how decisions apply. */
export function About() {
  const { data: about } = useSuspenseQuery(aboutQuery)
  const data = useData()
  const { user, demo, wazuh } = data
  return (
    <>
      <PageHeader title={tr('About')} about={tr('Data sources, how current they are, and how fixes and decisions are counted.')} />
      <div data-slot="about" className="grid desk:grid-cols-2 desk:[&>*:nth-child(2n)]:border-l">
        <Part title={tr('This instance')}>
          <FactList facts={instanceFacts(about, data)} />
        </Part>
        <Part title={tr('Remediation deadlines')}>
          <FactList
            facts={[
              ...(['critical', 'high', 'medium', 'low'] as const).map((l): [string, string] => [nameOf(l), many(about.sla.days[l], '{n} day from first detection', '{n} days from first detection')]),
              [tr('Known exploited (KEV)'), many(about.sla.kev, '{n} day, or the severity limit if shorter', '{n} days, or the severity limit if shorter')],
              ...(data.ownDeadlines ? [[tr('Some hosts'), tr('Have other days. The page of such a host names them.')] as [string, string]] : []),
              [tr('Counts as open'), tr('Awaiting review, Investigating and Remediation required. Other decisions stop the clock while they are active.')],
            ]}
          />
        </Part>
        <Part title={tr('Exploit data')}>
          <FactList facts={feedFacts(about)} />
          <FeedUpload why={whyNotAdmin({ user, demo }, tr('upload the lists'))} links={about.feeds.links} lists={about.feeds.lists} />
        </Part>
        <Part title={tr('Detection rules')}>
          <DetectionRules />
        </Part>
        <section className="border-t px-(--edge) py-4 desk:col-span-2">
          <h2 className="text-base font-semibold">{tr('How decisions apply')}</h2>
          <ol className="mt-2 grid max-w-[110ch] list-decimal gap-1.5 pl-5">
            <li>{tr('A decision on a host or on selected hosts wins over one for a group, which wins over one for an operating system, which wins over one for all hosts.')}</li>
            <li>{tr('At the same scope a decision for fixed hosts wins over a rule, and then the most recent one wins.')}</li>
            <li>{rich('A decision covers findings up to its severity. If {data} rates the finding higher later, the host returns to review.', { data: aScanner(data) })}</li>
            <li>{tr('A fixed decision covers only the hosts that matched when it was saved. A rule also covers hosts that match later.')}</li>
            <li>{tr('Decisions end at 00:00 UTC on their expiry date. Revoking or expiring a decision can bring back an earlier matching rule, but not one that closes findings while decisions need approval.')}</li>
            {wazuh && <li>{tr('A host is identified by its Wazuh agent ID and name. A re-enrolled or renamed agent counts as a new host.')}</li>}
            {!onlyWazuh(data) && <li>{tr('A host in a report is the same as one that is there already when the ID of the scanner, the name or the address fits and only one host fits. An image or app is identified by its full name. An administrator can join and separate them under Scanners.')}</li>}
            {hasSeveral(data) && <li>{tr('What several scanners find on the same host counts once, with the highest severity and the earliest day.')}</li>}
          </ol>
        </section>
      </div>
    </>
  )
}
const Part = ({ title, children }: { title: string; children: ReactNode }) => (
  <section className="min-w-0 border-t px-(--edge) py-4">
    <h2 className="mb-2 text-base font-semibold">{title}</h2>
    {children}
  </section>
)

function instanceFacts(a: AboutData, { wazuh, kinds }: Pick<Summary, 'wazuh' | 'kinds'>): [string, ReactNode][] {
  const loaded = a.refreshSeconds >= 0.1 ? tr(', loaded in {x1} s', { x1: a.refreshSeconds.toFixed(1) }) : ''
  const every = a.refreshMinutes % 60 ? plural(a.refreshMinutes, 'minute') : plural(a.refreshMinutes / 60, 'hour')
  const records = a.records ? many(a.records, ', from {n} Wazuh record (one per CVE and package)', ', from {n} Wazuh records (one per CVE and package)') : ''
  const reads: [string, ReactNode][] = [
    [tr('{x1} last checked', { x1: (a.live ? 'Wazuh' : tr('Demo')) }), momentWithYear(a.checked) + (a.failed || a.stale ? ' ' + tr('(the last read failed)') : '')],
    [tr('Read from {x1}', { x1: (a.live ? 'Wazuh' : tr('the demo')) }), tr('{x1} every {every}, or with Sync in the menu', { x1: a.listenMinutes ? many(a.listenMinutes, 'What changed every {n} minute and everything', 'What changed every {n} minutes and everything') : tr('Everything'), every })],
  ]
  return [
    [tr('Version'), a.version.slice(0, 12)],
    [tr('Data source'), a.source],
    [tr('Last change of the findings'), momentWithYear(a.updated) + loaded],
    ...(wazuh ? reads : []),
    [tr('Inventory'), tr('{kinds}, {CVEs}, {findings} (a CVE on {kinds4}){records}', { kinds: placesText(kinds), CVEs: plural(a.cves, 'CVE'), findings: plural(a.pairs, 'finding'), kinds4: aOneOf(kinds), records })],
    [tr('Decisions'), tr('{active} active, {events} recorded in the history', { active: num(a.active), events: num(a.events) })],
  ]
}

function feedFacts({ live, feeds }: AboutData): [string, ReactNode][] {
  const list = (n: number, part: FeedPart | null | undefined) => (
    <>
      <span className={n ? undefined : 'text-late'}>
        {n ? plural(n, 'CVE') : tr('Not loaded')}
        {part && tr(', of {day}', { day: shortDate(part.day) })}
        {part?.old && <span className="text-late">{tr(', old')}</span>}
      </span>
      {part && (
        <small className="block text-[13px] text-muted">{richMany(part.oldAfter, '{from}, read {at}. Old when its newest entry is more than {n} day ago.', '{from}, read {at}. Old when its newest entry is more than {n} days ago.', { from: part.from, at: momentWithYear(part.at) })}</small>
      )}
    </>
  )
  const download = !live ? (
    tr('Demo data')
  ) : feeds.off ? (
    tr('Turned off')
  ) : feeds.error ? (
    <>
      <span className="text-late">{rich('Failed: {error}', { error: feeds.error })}</span>
      <small className="block text-[13px] text-muted">{tr('Tried again every hour')}</small>
    </>
  ) : (
    many(feeds.hours, 'Every {n} hour', 'Every {n} hours')
  )
  return [
    [tr('CISA KEV catalog'), list(feeds.kev, feeds.kevFrom)],
    ...(feeds.lists === 'cisa'
      ? []
      : [
          [
            tr('EU KEV list'),
            <>
              {list(feeds.eu, feeds.euFrom)}
              <small className="block text-[13px] text-muted">{rich('Source: ENISA and the EU CSIRTs network. <link>About this list</link>', { link: (text) => <a className="text-action underline" href={feeds.links.euPage} target="_blank" rel="noreferrer">{text}</a> })}</small>
            </>,
          ] as [string, ReactNode],
        ]),
    [tr('FIRST EPSS scores'), list(feeds.epss, feeds.epssFrom)],
    [tr('Automatic download'), download],
  ]
}

function DetectionRules() {
  const data = useData()
  const { fixConfirmHours, fixVerifyDays, staleDays, checksHours, wazuh, reportDays } = data
  const from = aScanner(data)
  const read = many(fixConfirmHours, 'Two complete reads of a host that still reports, at least {n} hour apart, do not have the finding any more, and its package has a version without the flaw. That a program is only missing in the list of Wazuh proves nothing.', 'Two complete reads of a host that still reports, at least {n} hours apart, do not have the finding any more, and its package has a version without the flaw. That a program is only missing in the list of Wazuh proves nothing.')
  const reported = tr('A new complete report proves a fix, for example because the package has a version without the flaw, and no other scanner finds it.')
  const facts: [string, ReactNode][] = [
    [tr('Fixed'), onlyWazuh(data) ? read : wazuh ? tr('In Wazuh: {read} In reports: {reported}', { read, reported }) : reported],
    [tr('Marked as fixed'), many(fixVerifyDays, 'An analyst says it is fixed. If {from} still reports it {n} day later, it shows as "Fix not confirmed" and the earlier decision applies again, or the host returns to review. When no scanner reports it any more, it counts until one does, or until the list of programs shows a version with the flaw.', 'An analyst says it is fixed. If {from} still reports it {n} days later, it shows as "Fix not confirmed" and the earlier decision applies again, or the host returns to review. When no scanner reports it any more, it counts until one does, or until the list of programs shows a version with the flaw.', { from })],
    [tr('Reopened'), tr('A fixed finding that {from} reports again on the same host.', { from })],
    ...(wazuh ? [[tr('Out of date'), many(staleDays, 'An agent that never connected, was removed from Wazuh, or has not been seen for {n} day.', 'An agent that never connected, was removed from Wazuh, or has not been seen for {n} days.')] as [string, string]] : []),
    ...(onlyWazuh(data) ? [] : [[tr('Old report'), many(reportDays, 'An asset without a new report for {n} day. Its findings stay.', 'An asset without a new report for {n} days. Its findings stay.')] as [string, string]]),
    [tr('Severity changed'), tr('A decision covers findings up to the highest severity it was saved for. If {from} later rates a finding higher, or takes its severity back, that host returns to review.', { from })],
  ]
  if (checksHours && wazuh) facts.push([tr('Insecure settings'), many(checksHours, 'Read from Wazuh every {n} hour.', 'Read from Wazuh every {n} hours.')])
  return <FactList facts={facts} />
}
