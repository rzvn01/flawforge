import { useSuspenseQuery } from '@tanstack/react-query'
import { linkTo, type Params } from '@/address'
import { go, useShown } from '@/navigation'
import { PageHeader } from '@/parts/PageHeader'
import { Cell, HeadCell, inRow, NoRows, Row, RowLink, Table, TableHead } from '@/parts/ui/table'
import { planQuery, useData } from '@/queries'
import type { Plan, PlanWindow } from '@/types'
import { num, shortDate } from '@/words'
import { Choices } from './plan/Choices'
import { planParams } from './plan/planText'

// The pages under "Updates" in the menu: each answers one question with one table.

/** The plan that a page is made from. Which hosts it is about is in the address, and the same for all of these pages. Each of
 * them is about everything there is to do, so none of the updates is left out. */
export function usePlan(more: Record<string, string>) {
  const { params } = useShown()
  // A search and the choice of a risk are only on the pages that list all of something.
  const listed = more.of ? { ...(params.q && { find: params.q }), ...(params.risk && { risk: params.risk }), ...(more.of === 'ends' && params.support && { support: params.support }) } : {}
  const query = { ...planParams(params), take: 'all', ...listed, ...more }
  return { query, plan: useSuspenseQuery(planQuery(query)).data }
}

export { Systems } from './plan/Systems'

export { EndOfLife } from './plan/EndOfLife'
export { NoFix } from './plan/NoFix'

/** The next day of each maintenance window, with the updates that are due then. */
export function Maintenance() {
  const { user } = useData()
  const { plan } = usePlan({})
  return (
    <>
      <PageHeader title="Maintenance" about="The next maintenance windows, with their hosts and the updates to install." />
      <Choices plan={plan} updates={false} />
      <section data-slot="windows" className="min-w-0 border-t" aria-label="Maintenance">
        {plan.windows.length ? (
          <Table>
            <TableHead>
              <HeadCell className="w-32">Day</HeadCell>
              <HeadCell className="w-40 max-sm:hidden">Window</HeadCell>
              <HeadCell className="max-desk:hidden">Host groups</HeadCell>
              <HeadCell>Updates</HeadCell>
              <HeadCell numeric className="w-19">Hosts</HeadCell>
              <HeadCell numeric className="w-24 max-sm:hidden">Critical</HeadCell>
            </TableHead>
            <tbody>
              {plan.windows.map((w) => (
                <WindowRow key={w.day} window={w} plan={plan} />
              ))}
            </tbody>
          </Table>
        ) : (
          <NoRows>None of these hosts has a maintenance window ahead.</NoRows>
        )}
        <p className="px-(--edge) py-2 text-[13px] text-muted">
          "none set": these hosts have no maintenance window. {user.admin ? <a className="text-action underline underline-offset-3" href="/settings/host-facts">Set one under Settings, Host facts</a> : 'An administrator sets one under Settings, Host facts'}.
        </p>
      </section>
    </>
  )
}
function WindowRow({ window: w, plan }: { window: PlanWindow; plan: Plan }) {
  const names = w.steps.flatMap(({ n }) => plan.steps[n - 1]?.name ?? [])
  const text = names.slice(0, 4).join(', ') + (names.length > 4 ? ` and ${num(names.length - 4)} more` : '')
  const [only, ...others] = w.names ?? []
  const to: Params | undefined = only && !others.length ? { window: only } : undefined
  return (
    <Row data-window={w.day} onClick={to && inRow(() => go('Plan', to))}>
      <Cell>{w.day ? shortDate(w.day) : 'No day'}</Cell>
      <Cell data-cut className="max-sm:hidden">{w.names?.join(', ') ?? 'none set'}</Cell>
      <Cell data-cut className="max-desk:hidden" title={w.groups.join(', ')}>{w.groups.join(', ') || '–'}</Cell>
      <Cell data-cut title={names.join(', ')} className="font-semibold">{to ? <RowLink data-cut href={linkTo('Plan', to)}>{text}</RowLink> : text}</Cell>
      <Cell numeric>{num(w.hosts)}</Cell>
      <Cell numeric className="max-sm:hidden">{num(w.critical)}</Cell>
    </Row>
  )
}
