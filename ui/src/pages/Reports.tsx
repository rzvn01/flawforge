import { many, tr } from '@/lang'
import { rich } from '@/rich'
import { useState, type ReactNode } from 'react'
import { linkTo } from '@/address'
import { stateName } from '@/decisions'
import { cn } from '@/lib/cn'
import { SeverityChart } from '@/parts/charts/SeverityChart'
import { PageHeader } from '@/parts/PageHeader'
import { ReviewButton } from '@/parts/ReviewButton'
import { SeverityGauge } from '@/parts/SeverityGauge'
import { Select } from '@/parts/ui/form'
import { useData } from '@/queries'
import { aOneOf, placesText } from '@/scanners'
import type { Sla } from '@/types'
import { levelName, num, plural, share } from '@/words'
import { ReportTabs } from './reports/ReportTabs'

/** How the findings develop, and what is late. */
export function Reports() {
  const { total, kinds, records } = useData()
  const [days, setDays] = useState(30)
  return (
    <>
      <PageHeader title={tr('Reports')} about={many(total, '{n} finding (a CVE on {kinds}) across {kinds2}{x3}', '{n} findings (a CVE on {kinds}) across {kinds2}{x3}', { kinds: aOneOf(kinds), kinds2: placesText(kinds), x3: records ? tr(', from {records}', { records: many(records, '{n} Wazuh record', '{n} Wazuh records') }) : '' })}>
        <ReviewButton />
      </PageHeader>
      <ReportTabs />
      <div className="grid desk:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
        <Part
          title={tr('Findings by severity')}
          action={
            <Select id="days" aria-label={tr('Chart range')} value={days} onChange={(e) => setDays(Number(e.target.value))}>
              <option value="30">{tr('Last 30 days')}</option>
              <option value="14">{tr('Last 14 days')}</option>
              <option value="7">{tr('Last 7 days')}</option>
            </Select>
          }
        >
          <SeverityChart days={days} className="px-(--edge) pb-3" />
        </Part>
        <Part title={tr('Review status')} beside>
          <ReviewStatus />
        </Part>
        <Part title={tr('Past due by severity')}>
          <PastDue />
        </Part>
        <Part title={tr('Known exploited')} beside>
          <KnownExploited />
        </Part>
      </div>
    </>
  )
}

const Part = ({ title, action, beside, children }: { title: string; action?: ReactNode; beside?: boolean; children: ReactNode }) => (
  <section className={cn('min-w-0 border-t pb-2', beside && 'desk:border-l')}>
    <div className="flex min-h-12 items-center justify-between px-(--edge)">
      <h2 className="text-base font-semibold">{title}</h2>
      {action}
    </div>
    {children}
  </section>
)
const Line = ({ href, name, value, late }: { href: string; name: ReactNode; value: string; late?: boolean }) => (
  <a data-slot="report-line" href={href} className="flex min-h-(--row) items-center gap-2.5 border-t px-(--edge) py-1 hover:bg-hover">
    {name}
    <b className={cn('ml-auto font-figures font-semibold', late && 'text-late')}>{value}</b>
  </a>
)

function ReviewStatus() {
  const { states, totals } = useData()
  return states.map((state, i) => <Line key={state} href={linkTo('Vulnerabilities', { state })} name={stateName(state)} value={num(totals[i] ?? 0)} />)
}
function PastDue() {
  const { levels, sla, openBySeverity, overdueBySeverity, ownDeadlines } = useData()
  return [4, 3, 2, 1, 0].filter((i) => i || openBySeverity[0] || overdueBySeverity[0]).map((i) => {
    const level = levels[i] ?? ''
    const open = openBySeverity[i] ?? 0
    const late = overdueBySeverity[i] ?? 0
    return (
      <Line
        key={i}
        href={linkTo('Vulnerabilities', { overdue: 'yes', severity: level })}
        name={
          <>
            <SeverityGauge severity={i} />
            {levelName(i)}
            <small className="text-[13px] text-muted">
              {tr(ownDeadlines ? 'normally {days}, {share} of {findings} on time, past due:' : '{days}, {share} of {findings} on time, past due:', { days: plural(sla.days[level as keyof Sla['days']], 'day'), share: open ? share(open - late, open) : '100%', findings: plural(open, 'open finding') })}
            </small>
          </>
        }
        value={num(late)}
        late={late > 0}
      />
    )
  })
}
function KnownExploited() {
  const { feeds, kevPending, kevCVEs, kevOverdue = 0 } = useData()
  const count = (n: number) => (feeds.loaded ? num(n) : '–')
  return (
    <>
      <Line href="/vulnerabilities?state=needs-review&kev=yes" name={tr('CVEs awaiting review')} value={count(kevPending)} />
      <Line href="/vulnerabilities?kev=yes" name={tr('CVEs found')} value={count(kevCVEs)} />
      <Line href="/vulnerabilities?kev=yes&overdue=yes&match=all" name={tr('Past-due findings')} value={count(kevOverdue)} late={feeds.loaded && kevOverdue > 0} />
      {!feeds.loaded && (
        <p className="border-t px-(--edge) py-2 text-[13px] text-muted">{rich('The list of exploited CVEs is not loaded. <link>See why</link>', { link: (text) => <a className="text-action underline underline-offset-3" href="/about">{text}</a> })}</p>
      )}
    </>
  )
}
