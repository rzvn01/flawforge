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
      <PageHeader title="About" about="Data sources, how current they are, and how fixes and decisions are counted." />
      <div data-slot="about" className="grid desk:grid-cols-2 desk:[&>*:nth-child(2n)]:border-l">
        <Part title="This instance">
          <FactList facts={instanceFacts(about, data)} />
        </Part>
        <Part title="Remediation deadlines">
          <FactList
            facts={[
              ...(['critical', 'high', 'medium', 'low'] as const).map((l): [string, string] => [nameOf(l), `${plural(about.sla.days[l], 'day')} from first detection`]),
              ['Known exploited (KEV)', `${plural(about.sla.kev, 'day')}, or the severity limit if shorter`],
              ...(data.ownDeadlines ? [['Some hosts', 'Have other days. The page of such a host names them.'] as [string, string]] : []),
              ['Counts as open', 'Awaiting review, Investigating and Remediation required. Other decisions stop the clock while they are active.'],
            ]}
          />
        </Part>
        <Part title="Exploit data">
          <FactList facts={feedFacts(about)} />
          <FeedUpload why={whyNotAdmin({ user, demo }, 'upload the lists')} links={about.feeds.links} lists={about.feeds.lists} />
        </Part>
        <Part title="Detection rules">
          <DetectionRules />
        </Part>
        <section className="border-t px-(--edge) py-4 desk:col-span-2">
          <h2 className="text-base font-semibold">How decisions apply</h2>
          <ol className="mt-2 grid max-w-[110ch] list-decimal gap-1.5 pl-5">
            <li>A decision on a host or on selected hosts wins over one for a group, which wins over one for an operating system, which wins over one for all hosts.</li>
            <li>At the same scope a decision for fixed hosts wins over a rule, and then the most recent one wins.</li>
            <li>A decision covers findings up to its severity. If {aScanner(data)} rates the finding higher later, the host returns to review.</li>
            <li>A fixed decision covers only the hosts that matched when it was saved. A rule also covers hosts that match later.</li>
            <li>Decisions end at 00:00 UTC on their expiry date. Revoking or expiring a decision can bring back an earlier matching rule, but not one that closes findings while decisions need approval.</li>
            {wazuh && <li>A host is identified by its Wazuh agent ID and name. A re-enrolled or renamed agent counts as a new host.</li>}
            {!onlyWazuh(data) && <li>A host in a report is the same as one that is there already when the ID of the scanner, the name or the address fits and only one host fits. An image or app is identified by its full name. An administrator can join and separate them under Scanners.</li>}
            {hasSeveral(data) && <li>What several scanners find on the same host counts once, with the highest severity and the earliest day.</li>}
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
  const loaded = a.refreshSeconds >= 0.1 ? `, loaded in ${a.refreshSeconds.toFixed(1)} s` : ''
  const every = a.refreshMinutes % 60 ? plural(a.refreshMinutes, 'minute') : plural(a.refreshMinutes / 60, 'hour')
  const records = a.records ? `, from ${plural(a.records, 'Wazuh record')} (one per CVE and package)` : ''
  const reads: [string, ReactNode][] = [
    [(a.live ? 'Wazuh' : 'Demo') + ' last checked', momentWithYear(a.checked) + (a.failed || a.stale ? ' (the last read failed)' : '')],
    ['Read from ' + (a.live ? 'Wazuh' : 'the demo'), `${a.listenMinutes ? `What changed every ${plural(a.listenMinutes, 'minute')} and everything` : 'Everything'} every ${every}, or with Sync in the menu`],
  ]
  return [
    ['Version', a.version.slice(0, 12)],
    ['Data source', a.source],
    ['Last change of the findings', momentWithYear(a.updated) + loaded],
    ...(wazuh ? reads : []),
    ['Inventory', `${placesText(kinds)}, ${plural(a.cves, 'CVE')}, ${plural(a.pairs, 'finding')} (a CVE on ${aOneOf(kinds)})${records}`],
    ['Decisions', `${num(a.active)} active, ${num(a.events)} recorded in the history`],
  ]
}

function feedFacts({ live, feeds }: AboutData): [string, ReactNode][] {
  const list = (n: number, part: FeedPart | null | undefined) => (
    <>
      <span className={n ? undefined : 'text-late'}>
        {n ? num(n) + ' CVEs' : 'Not loaded'}
        {part && ', of ' + shortDate(part.day)}
        {part?.old && <span className="text-late">, old</span>}
      </span>
      {part && (
        <small className="block text-[13px] text-muted">
          {part.from}, read {momentWithYear(part.at)}. Old when its newest entry is more than {plural(part.oldAfter, 'day')} ago.
        </small>
      )}
    </>
  )
  const download = !live ? (
    'Demo data'
  ) : feeds.off ? (
    'Turned off'
  ) : feeds.error ? (
    <>
      <span className="text-late">Failed: {feeds.error}</span>
      <small className="block text-[13px] text-muted">Tried again every hour</small>
    </>
  ) : (
    'Every ' + plural(feeds.hours, 'hour')
  )
  return [
    ['CISA KEV catalog', list(feeds.kev, feeds.kevFrom)],
    ...(feeds.lists === 'cisa'
      ? []
      : [
          [
            'EU KEV list',
            <>
              {list(feeds.eu, feeds.euFrom)}
              <small className="block text-[13px] text-muted">
                Source: ENISA and the EU CSIRTs network. <a className="text-action underline" href={feeds.links.euPage} target="_blank" rel="noreferrer">About this list</a>
              </small>
            </>,
          ] as [string, ReactNode],
        ]),
    ['FIRST EPSS scores', list(feeds.epss, feeds.epssFrom)],
    ['Automatic download', download],
  ]
}

function DetectionRules() {
  const data = useData()
  const { fixConfirmHours, fixVerifyDays, staleDays, checksHours, wazuh, reportDays } = data
  const from = aScanner(data)
  const read = `Two complete reads of a host that still reports, at least ${plural(fixConfirmHours, 'hour')} apart, do not have the finding any more, and its package has a version without the flaw. That a program is only missing in the list of Wazuh proves nothing.`
  const reported = 'A new complete report proves a fix, for example because the package has a version without the flaw, and no other scanner finds it.'
  const facts: [string, ReactNode][] = [
    ['Fixed', onlyWazuh(data) ? read : wazuh ? `In Wazuh: ${read} In reports: ${reported}` : reported],
    ['Marked as fixed', `An analyst says it is fixed. If ${from} still reports it ${plural(fixVerifyDays, 'day')} later, it shows as "Fix not confirmed" and the earlier decision applies again, or the host returns to review. When no scanner reports it any more, it counts until one does, or until the list of programs shows a version with the flaw.`],
    ['Reopened', `A fixed finding that ${from} reports again on the same host.`],
    ...(wazuh ? [['Out of date', `An agent that never connected, was removed from Wazuh, or has not been seen for ${plural(staleDays, 'day')}.`] as [string, string]] : []),
    ...(onlyWazuh(data) ? [] : [['Old report', `An asset without a new report for ${plural(reportDays, 'day')}. Its findings stay.`] as [string, string]]),
    ['Severity changed', `A decision covers findings up to the highest severity it was saved for. If ${from} later rates a finding higher, or takes its severity back, that host returns to review.`],
  ]
  if (checksHours && wazuh) facts.push(['Insecure settings', `Read from Wazuh every ${plural(checksHours, 'hour')}.`])
  return <FactList facts={facts} />
}
