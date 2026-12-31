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
      <PageHeader title={params.host ? `Updates for ${params.name ?? 'one host'}` : 'All updates'} from={params.host ? { page: 'Host', name: params.name ?? 'Host', params: { id: params.host } } : undefined} about={(plan.kind === 'host' ? 'Which updates to install first.' : `Which packages to update first when ${kindNames[plan.kind][1].toLowerCase()} are built again.`) + ' Each row counts only what the rows above it leave. Closed findings, such as accepted risks, do not count.' + leftOut(plan.kind, plan.kinds)}>
        <Button data-action="copyplan" onClick={() => void copyText(planText(plan, scopeName(params, data, plan.kind), dayFromNow(0), location.origin + linkTo('Plan', { ...params, step: undefined })))}>
          <ClipboardCopy />
          Copy as text
        </Button>
        {plan.kind === 'host' && (
          <Button data-action="allcommands" aria-expanded={commands} disabled={!plan.steps.length} title={plan.steps.length ? 'The commands for all of these updates, host by host' : 'There is no update to list'} onClick={() => setCommands(!commands)}>
            <SquareTerminal />
            Commands
          </Button>
        )}
        <FileLinks url={exportUrl('plan.csv', query)} title={`One row for each ${plan.kind} of each update, for a deployment tool`} />
      </PageHeader>
      <Choices plan={plan} hint="Search update or package" />
      {commands && (
        <div className="max-h-[60dvh] overflow-auto border-t bg-raised py-3">
          <StepCommands query={query} />
        </div>
      )}
      {params.step && !linked && <LinkedStep name={params.step} query={query} />}
      <Gains plan={plan} />
      <section data-slot="steps" className="min-w-0 border-t" aria-label="Updates in order">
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
      <li>{noFix.findings ? `${plural(noFix.findings, 'finding')} on ${plural(noFix.hosts, kind)} ${noFix.findings === 1 ? 'has' : 'have'} no fix: ` : 'Every open finding here has a fix. '}<a className={link} href={linkTo('NoFix', within)}>No fix available</a></li>
      <li>{support.length ? `${num(support.length)} ${support.length === 1 ? 'system or program' : 'systems and programs'} without vendor support, or not for long: ` : ''}<a className={link} href={linkTo('EndOfLife', within)}>End of life</a></li>
      {kind === 'host' && data.windows && <li>{next?.day ? `The next maintenance window is on ${shortDate(next.day)}, for ${plural(next.hosts, 'host')}: ` : ''}<a className={link} href={linkTo('Maintenance', within)}>Maintenance</a></li>}
    </ul>
  )
}
const emptyText = ({ kind, hosts, all }: PatchPlan) => (!hosts ? `No ${kind} matches. Choose other ${kind}s.` : !all.findings ? `These ${kind}s have no open findings.` : 'No update to list.')

const kinds: [keyof Tally, string][] = [
  ['exploited', 'known exploited'],
  ['critical', 'critical'],
  ['late', 'past due'],
  ['findings', 'all findings'],
]
/** Effect of these updates, as shares of all open findings on these hosts. */
function Gains({ plan: { all, steps } }: { plan: PatchPlan }) {
  const { feeds } = useData()
  const after = steps.at(-1)?.after
  return (
    <section data-slot="figures" aria-label="Effect of these updates" className="flex flex-wrap items-baseline gap-x-6 gap-y-1 border-t px-(--edge) py-2.5 text-[13px]">
      <p className="font-medium">{steps.length === 1 ? 'This update removes' : `These ${num(steps.length)} updates remove`}</p>
      <dl className="contents">
      {kinds.map(([kind, name]) => {
        const gone = after?.[kind] ?? 0
        const unknown = kind === 'exploited' && !feeds.loaded
        const note = unknown ? 'the list of exploited CVEs is not loaded' : all[kind] ? `${num(gone)} of ${num(all[kind])}` : 'none are open'
        return (
          <div key={kind} data-slot="figure" className="flex items-baseline gap-2" title={`After ${plural(steps.length, 'update')}`}>
            <dt className="text-muted">{name}</dt>
            <dd><b className="text-base font-semibold">{unknown ? '–' : share(gone, all[kind])}</b><span className="ml-2 text-muted">({note})</span></dd>
          </div>
        )
      })}
      </dl>
    </section>
  )
}
