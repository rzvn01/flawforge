import { many, tr } from '@/lang'
import { rich } from '@/rich'
import { useSuspenseQuery } from '@tanstack/react-query'
import { linkTo, type Params } from '@/address'
import { notFixedText } from '@/changes'
import { cn } from '@/lib/cn'
import { useTabTitle } from '@/lib/useTabTitle'
import { useShown } from '@/navigation'
import { LineChart } from '@/parts/charts/LineChart'
import { Figure, figureRow } from '@/parts/Figure'
import { HostRows } from '@/parts/HostRows'
import { PageHeader } from '@/parts/PageHeader'
import { ReviewButton } from '@/parts/ReviewButton'
import { LinkButton } from '@/parts/ui/button'
import { teamQuery, useData } from '@/queries'
import { countKinds, placesText, manyOf } from '@/scanners'
import type { TeamDetail } from '@/types'
import { daysText, num, share, nameOf } from '@/words'

/** One team: where it stands, how that developed, and where to start. */
export function TeamPage() {
  const { params } = useShown()
  const { data: team } = useSuspenseQuery(teamQuery(params.id ?? ''))
  useTabTitle(team.name)
  return (
    <>
      <PageHeader title={team.name} about={`${placesText(team.kinds)}, ${many(team.decisions, '{n} active decision', '{n} active decisions')}`} from={{ page: 'Teams', name: tr('Teams') }}>
        <LinkButton data-action="to-hosts" href={linkTo('Hosts', { team: team.id })}>{nameOf(manyOf(team.kinds))}</LinkButton>
        <LinkButton data-action="to-updates" href={linkTo('Plan', { team: team.id })}>{tr('Updates')}</LinkButton>
        <LinkButton data-action="to-decisions" href={linkTo('Exceptions', { q: team.name })}>{tr('Decisions')}</LinkButton>
        <ReviewButton filters={{ team: team.id }} />
      </PageHeader>
      <Figures team={team} />
      <div className="grid border-t desk:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
        <section data-slot="team-trend" className="min-w-0 px-(--edge) py-3">
          <h2 className="pb-2 text-base leading-6 font-semibold">{tr('Open and past-due findings')}</h2>
          <LineChart
            days={team.trend.map((d) => d.day)}
            lines={[
              { name: tr('Open'), stroke: 'stroke-action', values: team.trend.map((d) => d.open) },
              { name: tr('Past due'), stroke: 'stroke-late', dashed: true, values: team.trend.map((d) => d.overdue) },
            ]}
          />
        </section>
        <section className="min-w-0 max-desk:border-t desk:border-l">
          <h2 className="px-(--edge) pt-3 pb-2 text-base leading-6 font-semibold">{rich('{x1} with most past-due findings', { x1: nameOf(manyOf(countKinds(team.topHosts))) })}</h2>
          {team.topHosts.length ? <HostRows hosts={team.topHosts} criticalName={tr('Critical awaiting review')} /> : <p className="px-(--edge) py-8 text-muted">{tr('Nothing is past due here.')}</p>}
        </section>
      </div>
    </>
  )
}

function Figures({ team }: { team: TeamDetail }) {
  const data = useData()
  const { feeds } = data
  const { id, pending, total, overdue, open, critical, kev, fixed, reopened, ontime, days, medianDays } = team
  const left = notFixedText(team)
  /** The findings on the hosts of this team. */
  const findings = (filters: Params) => linkTo('Vulnerabilities', { team: id, ...filters })
  return (
    <section data-slot="figures" className={cn(figureRow, 'desk:grid-cols-3 wide:grid-cols-6')}>
      <Figure href={findings({ state: 'needs-review' })} name={tr('Awaiting review')} value={num(pending)} note={tr('findings with no decision')} part={pending} whole={total} what={tr('of findings await review')} />
      <Figure href={findings({ overdue: 'yes' })} name={tr('Past due')} value={num(overdue)} note={tr('of {open} open findings', { open: num(open) })} part={overdue} whole={open} what={tr('of open findings are past due')} late={overdue > 0} />
      <Figure href={findings({ state: 'needs-review', severity: 'critical' })} name={tr('Critical awaiting review')} value={num(critical)} note="findings" />
      <Figure href={findings({ state: 'open', kev: 'yes' })} name={tr('Known exploited (KEV)')} value={feeds.loaded ? num(kev) : '–'} note={feeds.loaded ? tr('open findings') : tr('the list of exploited CVEs is not loaded')} late={kev > 0} />
      <Figure name={tr('Fixed in {days} days', { days })} value={num(fixed)} note={`${fixed || reopened ? tr('{ontime} within the deadline, {reopened} reopened', { ontime: share(ontime, fixed), reopened: num(reopened) }) : tr('no confirmed fixes yet')}${left && tr('. Not counted: {left}', { left })}`} />
      <Figure name={tr('Median time to fix')} value={daysText(medianDays ?? null)} note={tr('half of the fixes took this long or less')} />
    </section>
  )
}
