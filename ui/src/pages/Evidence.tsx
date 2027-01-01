import { rich } from '@/rich'
import { tr } from '@/lang'
import { useSuspenseQuery } from '@tanstack/react-query'
import { Download } from 'lucide-react'
import { exportUrl } from '@/api'
import { useShown } from '@/navigation'
import { PageHeader } from '@/parts/PageHeader'
import { Button } from '@/parts/ui/button'
import { reportQuery, useData } from '@/queries'
import { num, shortDate } from '@/words'
import { ReportTabs } from './reports/ReportTabs'
import { Choices } from './summary/Choices'

/** One file for somebody who checks the work: what was scanned, found and fixed in a time, and who decided what. */
export function Evidence() {
  const { params } = useShown()
  const { user } = useData()
  const query = Object.fromEntries(['period', 'from', 'to'].flatMap((name) => (params[name] ? [[name, params[name]]] : []))) as Record<string, string>
  const { data: report } = useSuspenseQuery(reportQuery(query))
  const { period, since, scansSince, fixes, balance } = report
  const contents: [string, string][] = [
    [tr('What was scanned'), tr('on which days each scanner looked at each host, and which hosts it did not see')],
    [tr('Findings'), tr('at the start and at the end, new, fixed within the deadline or later, gone without proof. In this time {new} were new and {fixed} were fixed', { new: num(balance.all.new), fixed: num(fixes.fixed) })],
    [tr('What was closed without a fix'), tr('who decided it, when, why, until when, who approved it, and what it covers')],
    ...(user.admin
      ? ([
          [tr('Rules'), tr('deadlines, approval and other settings, with the earlier and the later value of each change')],
          [tr('Access'), tr('accounts, API tokens and their changes')],
        ] as [string, string][])
      : []),
    [tr('How to check it'), tr('how to follow a finding from its discovery to its end, and a checksum of each file')],
  ]
  return (
    <>
      <PageHeader title={tr('Reports')} about={tr('Evidence for auditors for a chosen period, in one file: a readable report, and the data as CSV.')}>
        <Button asChild variant="primary">
          <a data-action="evidence" download href={exportUrl('evidence.zip', query)}>
            <Download />
            {tr('Download evidence')}
          </a>
        </Button>
      </PageHeader>
      <ReportTabs />
      <Choices report={report} whole />
      <section data-slot="evidence" className="grid gap-3 border-t px-(--edge) py-4">
        <h2 className="text-base font-semibold">{rich('{first} to {last}', { first: shortDate(period.first), last: shortDate(period.last) })}</h2>
        <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-[210px_minmax(0,1fr)]">
          {contents.map(([name, what]) => (
            <div key={name} className="contents">
              <dt className="font-medium">{name}</dt>
              <dd className="max-w-[90ch] text-muted max-sm:mb-2">{what}</dd>
            </div>
          ))}
        </dl>
        {since && <p data-slot="gap" className="max-w-[100ch]">{rich('The history begins on {since}. What happened before that day is not known here, and the file says so.', { since: shortDate(since) })}</p>}
        {(!scansSince || scansSince > period.first) && (
          <p data-slot="gap" className="max-w-[100ch]">{rich('{x1} For the days before, the file says "not known" and not "not scanned".', { x1: scansSince ? tr('Which hosts were scanned is noted since {scansSince}.', { scansSince: shortDate(scansSince) }) : tr('Which hosts were scanned is noted from today on.') })}</p>
        )}
        {!user.admin && <p data-slot="gap" className="max-w-[100ch]">{tr('The rules, the accounts and their changes are only in the file of an administrator.')}</p>}
        <p className="max-w-[100ch] text-muted">{tr('It has the names of all hosts, and says what happened, not whether that is enough for a law or a standard.')}</p>
      </section>
    </>
  )
}
