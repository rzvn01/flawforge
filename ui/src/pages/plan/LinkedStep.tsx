import { rich } from '@/rich'
import { tr } from '@/lang'
import { useSuspenseQuery } from '@tanstack/react-query'
import { useEffect } from 'react'
import { correctAddress, useShown, where } from '@/navigation'
import { planQuery } from '@/queries'
import type { PlanStep } from '@/types'
import { StepTable } from './StepTable'

/** The step with this key. For other hosts, another package of the same update can stand for it. */
export const stepOf = (steps: PlanStep[], key?: string) => steps.find((s) => s.key === key) ?? steps.find((s) => key && s.packages?.includes(key))

/** Opens the step that a link names by another package of it. */
export function useOpenStep(step?: PlanStep) {
  const { params } = useShown()
  const key = step?.key
  useEffect(() => {
    const now = where.get()
    if (key && key !== params.step && now.page === 'Plan' && now.params.step === params.step) correctAddress({ params: { ...now.params, step: key } })
  }, [key, params.step])
}

/** The update that a link is about, when the plan of the page ends before it. */
export function LinkedStep({ name, query }: { name: string; query: Record<string, string> }) {
  const { data: plan } = useSuspenseQuery(planQuery({ ...query, update: name }))
  const step = plan.steps[0]
  useOpenStep(step)
  return (
    <section data-slot="linked-step" aria-label={tr('Update of the link')} className="min-w-0 border-t">
      {step ? (
        <>
          <p className="border-b px-(--edge) py-2 text-muted">{tr('The link is about this update. It is not among the updates listed below.')}</p>
          <StepTable plan={{ ...plan, steps: [step] }} query={query} />
        </>
      ) : (
        <p role="status" className="px-(--edge) py-2 text-muted">{rich('The update “{name}” is no longer listed: no open finding on these {kinds} needs it.', { name, kinds: tr(plan.kind + 's') })}</p>
      )}
    </section>
  )
}
