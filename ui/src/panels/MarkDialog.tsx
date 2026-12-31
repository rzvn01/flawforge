import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import type { Params } from '@/address'
import * as api from '@/api'
import { hintFor, newTerms, savedText, stateName } from '@/decisions'
import { closeDialog } from '@/panels'
import { Field, FixedField, Select, Textarea } from '@/parts/ui/form'
import { onCurrent, refreshAndTell, undoAction, useData } from '@/queries'
import type { AssetKind, PlanStep } from '@/types'
import { plural } from '@/words'
import { OwnerField } from './DecisionFields'
import { DialogFrame, Impact } from './DialogFrame'
import { useInView } from './useInView'

type Request = Parameters<typeof api.markStep>[0]

/** What a step of the patch plan removes is to be remediated: one decision for each CVE, all with the same owner. */
export function MarkDialog({ step, of, plan }: { step: PlanStep; of: AssetKind; plan: Params }) {
  const data = useData()
  const [{ owner, reason }, setTerms] = useState(() => newTerms(data, { owner: plan.team ?? data.user.groups?.[0] }))
  const preview = useMutation({ mutationKey: ['decision'], mutationFn: (request: Request) => onCurrent(api.previewMark(request)) })
  const save = useMutation({
    mutationKey: ['decision'],
    mutationFn: (request: Request) => onCurrent(api.markStep(request)),
    onSuccess: (saved) => {
      closeDialog()
      return refreshAndTell(savedText(saved, ` for ${step.name}`), undoAction(saved.ids))
    },
    onError: () => preview.reset(),
  })
  const found = preview.data
  const [state, setState] = useState<'remediation-required' | 'fixed'>(step.pending ? 'remediation-required' : 'fixed')
  const isFixed = state === 'fixed'
  const button = useInView(found)
  function change(next: { owner?: string; reason?: string }) {
    setTerms((terms) => ({ ...terms, ...next }))
    preview.reset()
    save.reset()
  }
  function send() {
    const request = { plan: new URLSearchParams(plan as Record<string, string>).toString(), update: step.key, state, owner, reason, revision: data.revision }
    // Exactly what was previewed, with its revision: the server refuses when somebody decided after that.
    if (found) return save.mutate({ ...preview.variables, fingerprint: found.fingerprint })
    save.reset()
    preview.mutate(request)
  }
  return (
    <DialogFrame
      title="Decide on this update"
      about={
        <span>
          <strong className="font-semibold">{step.name}</strong>: the findings that this update removes on {plural(step.hosts, of)}. {isFixed ? 'All that are open get it, also those that are in work.' : 'Those that have a decision keep it.'}
        </span>
      }
      ok={found ? of === 'image' ? 'Save decisions' : 'Save ' + plural(found.cves, 'decision') : 'Preview impact'}
      busy={preview.isPending || save.isPending}
      error={preview.error ?? save.error}
      onSubmit={send}
      button={button}
    >
      <div className="grid gap-3 sm:grid-cols-2">
        {of === 'host' ? (
          <Field name="Decision">
            <Select name="state" value={state} onChange={(e) => {
              setState(e.target.value as typeof state)
              change({})
            }}>
              <option value="remediation-required" disabled={!step.pending}>{stateName('remediation-required')}</option>
              <option value="fixed">{stateName('fixed')}: the update is installed</option>
            </Select>
          </Field>
        ) : <FixedField name="Decision" value={stateName(state)} />}
        <OwnerField owner={owner} onChange={(next) => change({ owner: next })} />
      </div>
      <p className="-mt-1 text-[13px] text-muted">{hintFor(data, state)}</p>
      <Field name="Note (optional)">
        <Textarea name="reason" maxLength={1000} value={reason} onChange={(e) => change({ reason: e.target.value })} />
      </Field>
      {found && (
        <Impact>
          <strong className="font-semibold">
            {plural(found.findings, isFixed ? 'open finding' : 'finding')}{!isFixed && ' awaiting review'} will get this decision: one decision for each of {plural(found.cves, 'CVE')}{of === 'image' && ' and image'}.
          </strong>
          {of === 'image' && <span>It holds for any version of these images, also those that are built later, so the next build does not await review again.</span>}
          {found.leftCVEs > 0 && (
            <span>
              One save takes at most 1,000 CVEs or 100,000 findings, the most urgent first. {plural(found.leftFindings, 'finding')} of {plural(found.leftCVEs, 'CVE')} stay as they are; decide again for them.
            </span>
          )}
        </Impact>
      )}
    </DialogFrame>
  )
}
