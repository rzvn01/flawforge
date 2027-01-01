import { tr } from '@/lang'
import { useQuery } from '@tanstack/react-query'
import { linkTo } from '@/address'
import { aboutSteps, PlanSteps } from '@/parts/PlanSteps'
import { ErrorText } from '@/parts/ui/form'
import { planQuery, useData } from '@/queries'
import { kindsOf } from '@/scanners'
import { workText } from '@/noFix'
import { messageOf } from '@/words'
import { planParams } from '../plan/planText'
import { names } from './blocks'
import { Nothing, Part } from './Part'

/** What fits beside the rest of the page. The link above them has all. */
const first = 10

/** The same plan as on its page, before anything is chosen there. It is worked out on demand, so the rest of the page does not wait for it. */
export function FirstSteps() {
  const { kinds } = useData()
  return (
    <Part name="steps" title={names.plan} about={aboutSteps(kindsOf(kinds)[0] ?? 'host', kinds)} link={<a className="text-action hover:underline" href={linkTo('Plan')}>{tr('Show all updates')}</a>}>
      <Steps />
      <Doable />
    </Part>
  )
}
/** How much of the open work can be done at all. */
function Doable() {
  const { work } = useData()
  if (!work?.open) return null
  return (
    <p data-slot="work" className="border-t px-(--edge) py-2 text-[13px] text-muted">
      {workText(work)} {work.fixable < work.open && <a className="text-action underline" href={linkTo('Vulnerabilities', { state: 'open', fix: 'no' })}>{tr('Show them')}</a>}
    </p>
  )
}
function Steps() {
  const { data: plan, error } = useQuery(planQuery(planParams({})))
  if (error) return <div className="px-(--edge) py-3"><ErrorText>{messageOf(error)}</ErrorText></div>
  if (!plan) return <div className="min-h-55"><Nothing>{tr('Loading the updates…')}</Nothing></div>
  if (!plan.steps.length) return <Nothing>{tr('No update with a known fixed version is waiting.')}</Nothing>
  return <PlanSteps steps={plan.steps.slice(0, first)} kind={plan.kind} />
}
