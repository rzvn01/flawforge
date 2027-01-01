import { many, tr } from '@/lang'
import { rich } from '@/rich'
import { useSuspenseQuery } from '@tanstack/react-query'
import { Download, Printer } from 'lucide-react'
import { exportUrl } from '@/api'
import { useTabTitle } from '@/lib/useTabTitle'
import { useShown } from '@/navigation'
import { FileLinks } from '@/parts/FileLinks'
import { LineChart } from '@/parts/charts/LineChart'
import { FactList } from '@/parts/FactList'
import { Figure, figureRow } from '@/parts/Figure'
import { cn } from '@/lib/cn'
import { PageHeader } from '@/parts/PageHeader'
import { Button } from '@/parts/ui/button'
import { reportQuery, useData } from '@/queries'
import { headOf, manyOf, whenFixed } from '@/scanners'
import { besideFigure, kernelGapText, uncheckedReport } from '@/unchecked'
import { repeatText } from '@/versions'
import type { Coverage } from '@/types'
import { inLocalTime, dayFromNow, daysText, momentWithYear, num, share, shortDate } from '@/words'
import { everything } from './decisions/scopeText'
import { ReportTabs } from './reports/ReportTabs'
import { Balance, PackageCauses } from './summary/Changes'
import { Choices } from './summary/Choices'
import { Decided } from './summary/Decided'
import { NextSteps } from './summary/NextSteps'
import { Part, PartsTitle } from './summary/Part'
import { Repairs } from './summary/Repairs'
import { changeText, criticalText, hostTexts, lookText, movedText, spanText } from './summary/texts'
import type { Report } from './summary/types'

/** Two dates compared for a manager, on screen and on paper. */
export function Summary() {
  const { params } = useShown()
  const { kinds } = useData()
  const query = Object.fromEntries(['period', 'from', 'to', 'team', 'group'].flatMap((name) => (params[name] ? [[name, params[name]]] : []))) as Record<string, string>
  const { data: report } = useSuspenseQuery(reportQuery(query))
  const { period, scope, sentence, since, made, balance, next } = report
  // The browser offers this as the name of the PDF.
  useTabTitle(tr('Vulnerability report, {name}, {first} to {last}', { name: scope.name, first: period.first, last: period.last }))
  const compared = balance.thenDay ? tr(', compared with the end of {thenDay}', { thenDay: shortDate(balance.thenDay) }) : ''
  const recorded = report.open.now != null
  return (
    <>
      <div className="contents print:hidden">
        <PageHeader title={tr('Reports')} about={tr('What changed between two dates and what to do next. Written for management.')}>
          <FileLinks url={exportUrl('comparison.csv', query)} />
          <Button asChild variant="outline">
            <a data-export="pdf" download title={tr('All figures as tables. To pass the report on as it is on this page, use Print or save as PDF')} href={exportUrl('comparison.pdf', query)}>
              <Download />
              {tr('Export tables as PDF')}
            </a>
          </Button>
          <Button variant="primary" data-action="print" onClick={() => window.print()}>
            <Printer />
            {tr('Print or save as PDF')}
          </Button>
        </PageHeader>
        <ReportTabs />
      </div>
      <Choices report={report} />
      <article data-slot="report">
        <header className="px-(--edge) pt-3 pb-4 max-print:border-t">
          <p className="hidden pb-1 text-xl font-semibold print:block">{tr('Vulnerability report')}</p>
          <p className="text-[13px] text-muted">{rich('{x1}, {report}{compared}. Made on {made}.', { x1: scope.kind === 'all' ? everything(kinds) : scope.name, report: spanText(report), compared, made: momentWithYear(made) })}</p>
          <p data-slot="sentence" className="max-w-[90ch] pt-2 text-lg leading-7 font-medium wrap-anywhere">{sentence}</p>
          {report.sources?.map((text) => <p key={text} data-slot="old-data" className="pt-1 font-medium text-warn">{inLocalTime(text)}</p>)}
          {since && recorded && <p className="pt-1 text-[13px] text-muted">{rich('The history begins on {since}: what happened before that day is not known here.', { since: shortDate(since) })}</p>}
        </header>
        {recorded && <Changed report={report} />}
        {report.repairs && <Repairs repairs={report.repairs} first={period.first} />}
        <PartsTitle>{period.last < dayFromNow(0) ? tr('What to do next, as of {x1}', { x1: shortDate(dayFromNow(0)) }) : tr('What to do next')}</PartsTitle>
        <NextSteps next={next} scope={scope} kinds={report.hosts.kinds} accepted={report.accepted} />
      </article>
    </>
  )
}

/** "8 of 10 hosts, images and apps in the last 14 days. Not known: 1." */
const scannedText = ({ scanned, hosts, unknown, days }: Coverage) =>
  many(days, '{scanned} of {hosts} hosts, images and apps in the last {n} day.{x3}', '{scanned} of {hosts} hosts, images and apps in the last {n} days.{x3}', { scanned: num(scanned), hosts: num(hosts), x3: (unknown ? ' ' + tr('Not known: {unknown}.', { unknown: num(unknown) }) : '') })

function Changed({ report }: { report: Report }) {
  const data = useData()
  const { feeds, fixConfirmHours } = data
  const { scope, open, critical, exploited, overdue, trend, fixes, fixed, why, rules = [] } = report
  const hosts = hostTexts(report.hosts)
  const repeats = report.versions ? repeatText(report.versions) : report.hosts.kinds.image ? tr('Each version of an image counts, also older ones.') : ''
  return (
    <>
      <PartsTitle>{tr('What changed')}</PartsTitle>
      <section data-slot="figures" className={cn(figureRow, 'desk:grid-cols-4 print:grid-cols-4 print:[&>*+*]:border-l')}>
        <Figure name={tr('Open findings')} value={open.now == null ? '–' : num(open.now)} note={changeText(open)} lacks={besideFigure(report.unchecked, data.systemsUnknown)} />
        <Figure name={tr('Critical findings')} value={critical.now == null ? '–' : num(critical.now)} note={criticalText(report)} />
        <Figure name={tr('Known exploited, open')} value={exploited.now == null ? '–' : num(exploited.now)} note={exploited.now == null && !feeds.loaded ? tr('the list of exploited CVEs is not loaded') : changeText(exploited)} />
        <Figure name={tr('Past due')} value={overdue.now == null ? '–' : num(overdue.now)} note={changeText(overdue)} late={!!overdue.now} />
      </section>
      {repeats && <p data-slot="repeats" className="px-(--edge) py-3 text-[13px] text-muted">{repeats}</p>}
      {/* A number that moved without any work says so right here. */}
      {(why || rules.length > 0) && (
        <div data-slot="why" className="grid gap-0.5 border-t px-(--edge) py-2 text-[13px]">
          {why && <p><b className="font-semibold">{movedText(open)}:</b> {why}.</p>}
          {rules.map((rule) => <p key={rule}>{rule}</p>)}
        </div>
      )}
      <Part name="balance" title={tr('Findings by severity')}>
        <Balance balance={report.balance} />
      </Part>
      <div className="grid desk:grid-cols-2 print:grid-cols-2">
        <Part name="fixed" title={tr('Fixed: {findings}', { findings: num(fixed.findings) })} about={tr('The packages with the most critical fixes. They were updated or removed.')}>
          <PackageCauses causes={fixed} none={tr('Nothing was fixed in this time. {data}', { data: whenFixed(data, fixConfirmHours) })} />
        </Part>
        <Part name="new" title={tr('New: {findings}', { findings: num(report.new.findings) })} about={tr('The packages with the most new critical findings.')} beside>
          <PackageCauses causes={report.new} none={tr('Nothing new was found in this time.')} />
        </Part>
      </div>
      <Part name="trend" title={tr('Open and past-due findings by day')}>
        <div className="px-(--edge)">
          <LineChart
            days={trend.map((d) => d.day)}
            lines={[
              { name: tr('Open'), stroke: 'stroke-action', values: trend.map((d) => d.open) },
              { name: tr('Past due'), stroke: 'stroke-late', dashed: true, values: trend.map((d) => d.overdue) },
            ]}
          />
        </div>
      </Part>
      <div className="grid desk:grid-cols-2 print:grid-cols-2">
        <Part name="facts" title={tr('Deadlines and {kinds}', { kinds: manyOf(report.hosts.kinds) })}>
          <div className="px-(--edge) [&_dl]:sm:grid-cols-[170px_minmax(0,1fr)] print:[&_dl]:grid-cols-[180px_minmax(0,1fr)]">
            <FactList
              facts={[
                [tr('Fixed within the deadline'), fixes.fixed ? tr('{ontime}, {ontime2} of {fixed}', { ontime: share(fixes.ontime, fixes.fixed), ontime2: num(fixes.ontime), fixed: num(fixes.fixed) }) : tr('No fixes')],
                [tr('Median time to fix'), fixes.medianDays == null ? tr('No fixes') : daysText(fixes.medianDays)],
                [tr('Came back after a fix'), num(fixes.reopened)],
                ...(report.rated ? [[tr('With a custom rating'), tr('{rated} open, rated higher than the scanner reports. Their deadline follows the higher rating.', { rated: num(report.rated) })] as [string, string]] : []),
                [headOf(report.hosts.kinds), hosts.number],
                ...(report.coverage ? [[tr('Scanned lately, today'), scannedText(report.coverage)] as [string, string]] : []),
                ...(report.unchecked ? [[tr('System seems unchecked'), tr('{unchecked}. Wazuh reports no flaw of the system itself on any of these hosts: it may not know the system, or all of them have every update. The figures above only count the flaws of their programs.', { unchecked: uncheckedReport(report.unchecked) })] as [string, string]] : []),
                ...(report.kernelGap ? [[tr('Kernel flaws can be missing'), many(report.kernelGap, 'On {n} host. {kernelGapText}', 'On {n} hosts. {kernelGapText}', { kernelGapText })] as [string, string]] : []),
                ...(report.unreadable ? [[tr('Reports not readable'), tr('{then} at the start, {now} at the end. The figures of that day lack their findings.', { then: num(report.unreadable.then), now: num(report.unreadable.now) })] as [string, string]] : []),
                [tr('Joined#hosts'), hosts.joined],
                [tr('Left'), hosts.left],
                ...(report.firstLooks.findings ? [[tr('First look'), lookText(report.firstLooks)] as [string, string]] : []),
              ]}
            />
          </div>
        </Part>
        <Part name="decided" title={tr('Decisions')} about={{ all: undefined, team: tr('Decisions that this team owns, with all hosts they cover.'), group: tr('Decisions on hosts of this group, with all hosts they cover.') }[scope.kind]} beside>
          <Decided decisions={report.decisions} accepted={report.accepted} />
        </Part>
      </div>
    </>
  )
}
