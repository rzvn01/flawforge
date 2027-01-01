import { many, tr } from '@/lang'
import { useSuspenseQuery } from '@tanstack/react-query'
import { ClipboardCopy, SquareTerminal } from 'lucide-react'
import { useState } from 'react'
import { linkTo } from '@/address'
import { exportUrl } from '@/api'
import { useShown } from '@/navigation'
import { FileLinks } from '@/parts/FileLinks'
import { PageHeader } from '@/parts/PageHeader'
import { leftOut } from '@/parts/PlanSteps'
import { Button } from '@/parts/ui/button'
import { noMatch, NoRows } from '@/parts/ui/table'
import { planQuery, useData } from '@/queries'
import { kindNames } from '@/scanners'
import type { Plan as PatchPlan, Tally } from '@/types'
import { dayFromNow, num, plural, share, shortDate } from '@/words'
import { Choices } from './plan/Choices'
import { copyText } from './plan/copyText'
import { LinkedStep, stepOf, useOpenStep } from './plan/LinkedStep'
import { listParams, planText, scopeName, shortfall, takeOf } from './plan/planText'
import { StepCommands } from './plan/StepCommands'
import { StepTable } from './plan/StepTable'

/** Which updates to install first, on which hosts, and what that brings. */
export function Plan() {
  const data = useData()
  const { params } = useShown()
  const query = listParams(params)
  const [commands, setCommands] = useState(false)
  const narrowed = !!(params.q || params.risk || params.of)
  const { data: plan } = useSuspenseQuery(planQuery(query))
  const note = shortfall(plan, takeOf(params))
  const linked = stepOf(plan.steps, params.step)
  useOpenStep(linked)
  return (
    <>
      <PageHeader title={params.host ? tr('Updates for {x1}', { x1: params.name ?? tr('one host') }) : tr('All updates')} from={params.host ? { page: 'Host', name: params.name ?? tr('Host'), params: { id: params.host } } : undefined} about={tr('{x1} Each row counts only what the rows above it leave. Closed findings, such as accepted risks, do not count.{kind}', { x1: (plan.kind === 'host' ? tr('Which updates to install first.') : tr('Which packages to update first when {x1} are built again.', { x1: kindNames[plan.kind][1].toLowerCase() })), kind: leftOut(plan.kind, plan.kinds) })}>
        <Button data-action="copyplan" onClick={() => void copyText(planText(plan, scopeName(params, data, plan.kind), dayFromNow(0), location.origin + linkTo('Plan', { ...params, step: undefined })))}>
          <ClipboardCopy />
          {tr('Copy as text')}
        </Button>
        {plan.kind === 'host' && (
          <Button data-action="allcommands" aria-expanded={commands} disabled={!plan.steps.length} title={plan.steps.length ? tr('The commands for all of these updates, host by host') : tr('There is no update to list')} onClick={() => setCommands(!commands)}>
            <SquareTerminal />
            {tr('Commands')}
          </Button>
        )}
        <FileLinks url={exportUrl('plan.csv', query)} title={tr('One row for each {kind} of each update, for a deployment tool', { kind: tr(plan.kind) })} />
      </PageHeader>
      <Choices plan={plan} hint={tr('Search update or package')} />
      {commands && (
        <div className="max-h-[60dvh] overflow-auto border-t bg-raised py-3">
          <StepCommands query={query} />
        </div>
      )}
      {params.step && !linked && <LinkedStep name={params.step} query={query} />}
      <Gains plan={plan} />
      <section data-slot="steps" className="min-w-0 border-t" aria-label={tr('Updates in order')}>
        {note && <p data-slot="shortfall" className="border-b px-(--edge) py-2 text-muted">{note}</p>}
        {plan.steps.length ? <StepTable plan={plan} query={query} /> : <NoRows>{narrowed ? noMatch : emptyText(plan)}</NoRows>}
      </section>
      <Beside plan={plan} />
    </>
  )
}
/** What no update of this list does, each on a page of its own. */
function Beside({ plan: { kind, noFix, windows, support } }: { plan: PatchPlan }) {
  const { params } = useShown()
  const data = useData()
  const within = { kind: params.kind, group: params.group, team: params.team, window: params.window, critical: params.critical, host: params.host, name: params.name }
  const [next] = windows
  const link = 'text-action underline underline-offset-3'
  return (
    <ul data-slot="beside" className="grid gap-1 border-t px-(--edge) py-3 text-[13px] text-muted">
      <li>{noFix.findings ? many(noFix.findings, '{n} finding on {hosts} has no fix:', '{n} findings on {hosts} have no fix:', { hosts: plural(noFix.hosts, kind) }) + ' ' : tr('Every open finding here has a fix.') + ' '}<a className={link} href={linkTo('NoFix', within)}>{tr('No fix available')}</a></li>
      <li>{support.length ? many(support.length, '{n} system or program without vendor support, or not for long:', '{n} systems and programs without vendor support, or not for long:') + ' ' : ''}<a className={link} href={linkTo('EndOfLife', within)}>{tr('End of life')}</a></li>
      {kind === 'host' && data.windows && <li>{next?.day ? many(next.hosts, 'The next maintenance window is on {day}, for {n} host:', 'The next maintenance window is on {day}, for {n} hosts:', { day: shortDate(next.day) }) + ' ' : ''}<a className={link} href={linkTo('Maintenance', within)}>{tr('Maintenance')}</a></li>}
    </ul>
  )
}
const emptyText = ({ kind, hosts, all }: PatchPlan) => (!hosts ? tr('None of the {kinds} match. Choose others.', { kinds: tr(kind + 's') }) : !all.findings ? tr('These {kinds} have no open findings.', { kinds: tr(kind + 's') }) : tr('No update to list.'))

const kinds: [keyof Tally, string][] = [
  ['exploited', tr('known exploited')],
  ['critical', tr('critical')],
  ['late', tr('past due')],
  ['findings', tr('all findings')],
]
/** Effect of these updates, as shares of all open findings on these hosts. */
function Gains({ plan: { all, steps } }: { plan: PatchPlan }) {
  const { feeds } = useData()
  const after = steps.at(-1)?.after
  return (
    <section data-slot="figures" aria-label={tr('Effect of these updates')} className="flex flex-wrap items-baseline gap-x-6 gap-y-1 border-t px-(--edge) py-2.5 text-[13px]">
      <p className="font-medium">{steps.length === 1 ? tr('This update removes') : tr('These {length} updates remove', { length: num(steps.length) })}</p>
      <dl className="contents">
      {kinds.map(([kind, name]) => {
        const gone = after?.[kind] ?? 0
        const unknown = kind === 'exploited' && !feeds.loaded
        const note = unknown ? tr('the list of exploited CVEs is not loaded') : all[kind] ? tr('{gone} of {x2}', { gone: num(gone), x2: num(all[kind]) }) : tr('none are open')
        return (
          <div key={kind} data-slot="figure" className="flex items-baseline gap-2" title={many(steps.length, 'After {n} update', 'After {n} updates')}>
            <dt className="text-muted">{name}</dt>
            <dd><b className="text-base font-semibold">{unknown ? '–' : share(gone, all[kind])}</b><span className="ml-2 text-muted">({note})</span></dd>
          </div>
        )
      })}
      </dl>
    </section>
  )
}
