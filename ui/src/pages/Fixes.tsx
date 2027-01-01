import { inside, tr } from '@/lang'
import { useSuspenseQuery } from '@tanstack/react-query'
import { useEffect } from 'react'
import { fixesUrl } from '@/api'
import { correctAddress, useShown, where } from '@/navigation'
import { FileLinks } from '@/parts/FileLinks'
import { ChangeRows } from '@/parts/ChangeRows'
import { ListPager } from '@/parts/ListPage'
import { useKnown } from '@/filters'
import { ColumnsFilter, FilterSelect } from '@/parts/lists'
import { PageHeader } from '@/parts/PageHeader'
import { noMatch, NoRows, Part } from '@/parts/ui/table'
import { changesQuery, everyChangeQuery, useData } from '@/queries'
import { whenFixed } from '@/scanners'
import { FixFigures } from './reports/FixFigures'
import { ReportTabs } from './reports/ReportTabs'

/** What was fixed: how much, how fast, what came back, and each of these findings. */
export function Fixes() {
  const data = useData()
  const { params, number, rows } = useShown()
  const days = Number(params.days ?? 30)
  const team = useKnown('team', ['none', ...data.owners.map((o) => o.id)]) || undefined
  const { data: changes } = useSuspenseQuery(changesQuery(days, team))
  const { data: list } = useSuspenseQuery(everyChangeQuery({ params, number, rows }))
  // A page past the end is the last one.
  useEffect(() => {
    if (list.number !== number && where.get().number === number) correctAddress({ number: list.number })
  }, [list.number, number])
  return (
    <>
      <PageHeader title={tr('Reports')} about={tr('A finding counts as fixed only with a proof: the installed version no longer has the flaw, or a complete report shows that it is gone. When it comes back, it is reopened and does not count as fixed any more.')}>
        <FileLinks id="fixexport" url={fixesUrl(params)} />
      </PageHeader>
      <ReportTabs />
      <div data-slot="filters" className="flex flex-wrap gap-2 border-t px-(--edge) py-2">
        <FilterSelect name="days" label={tr('Period')} first={tr('Last 30 days')} options={[['90', tr('Last 90 days')], ['365', tr('Last 365 days')]]} />
        <FilterSelect name="change" label={tr('Change')} first={tr('Fixed and reopened')} options={[['fixed', tr('Fixed')], ['reopened', tr('Reopened')]]} />
        <FilterSelect name="team" label={tr('Owner team')} first={tr('All hosts')} unusable={!data.hostRules && !params.team && tr('No team has hosts yet')} options={[...data.owners.map((o) => [o.id, o.name] as const), ['none', tr('No owner team')] as const]} />
        <ColumnsFilter />
      </div>
      <FixFigures changes={changes} />
      <section id="results" aria-labelledby="fixes-title" className="flex min-w-0 shrink-0 flex-col border-t">
        <h2 id="fixes-title" className="px-(--edge) pt-3 pb-2 text-base font-semibold">{params.change === 'fixed' ? tr('Fixed findings') : params.change === 'reopened' ? tr('Reopened findings') : tr('Fixed and reopened findings')}</h2>
        {(list.total > 0 || params.columns) && <Part value={list.items.length < list.total ? 'page' : 'paged'}><ChangeRows rows={list.items} hosts listed /></Part>}
        {!list.total && <NoRows>{params.columns ? noMatch : tr('Nothing was {x1} in this period. {data}', { x1: params.change === 'fixed' ? inside(tr('Fixed')) : params.change === 'reopened' ? inside(tr('Reopened')) : tr('fixed or reopened'), data: whenFixed(data, data.fixConfirmHours) })}</NoRows>}
        <ListPager list={list} />
      </section>
    </>
  )
}
