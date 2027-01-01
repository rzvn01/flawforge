import { tr } from '@/lang'
import { useState } from 'react'
import { expiryRule, hintFor, isUndecided, needsReason, noEnd, openDecisions, stateName, withState } from '@/decisions'
import { Checkbox, Field, Input, Select, Textarea } from '@/parts/ui/form'
import { useData } from '@/queries'
import { theScanners } from '@/scanners'
import type { Terms } from '@/types'
import { unreportedState } from '@/unreported'
import { dayFromNow } from '@/words'

interface Props {
  terms: Terms
  onChange: (change: Partial<Terms>) => void
  /** A rule carries closed decisions only: open ones would keep new hosts out of review. */
  forRule?: boolean
  /** A decision for any version of an image cannot say that it is fixed. */
  noFix?: boolean
  /** A decision that exists may keep an end date that is near. */
  existing?: boolean
  /** Nobody reports the findings any more, so somebody can say that this was checked. */
  gone?: boolean
  /** It is about a critical finding or a known exploited CVE, for which a reason can be required. */
  severe?: boolean
  /** Start with the end date instead of the decision. */
  focusEnd?: boolean
}
/** The team that owns a decision, or a name when there are no teams. */
export function OwnerField({ owner, onChange }: { owner: string; onChange: (owner: string) => void }) {
  const { owners } = useData()
  return (
    <Field name={owners.length ? tr('Owner team') : tr('Owner')}>
      {owners.length ? (
        <Select name="owner" required value={owner} onChange={(e) => onChange(e.target.value)}>
          {owners.map((o) => (
            <option key={o.id} value={o.id}>
              {o.name}
            </option>
          ))}
        </Select>
      ) : (
        <Input name="owner" required maxLength={120} value={owner} onChange={(e) => onChange(e.target.value)} />
      )}
    </Field>
  )
}
/** For what cannot be updated at all: somebody has to say so, an empty date is not enough. */
export const NoEnd = ({ on, onChange }: { on: boolean; onChange: (on: boolean) => void }) => (
  <label className="flex w-fit items-center gap-2">
    <Checkbox name="endless" checked={on} onChange={(e) => onChange(e.target.checked)} />
    {tr('No end date')}
  </label>
)
/** Decision, owner, end date and note: the same fields in every decision dialog. */
export function DecisionFields({ terms, onChange, forRule, noFix, existing, gone, severe = false, focusEnd }: Props) {
  const data = useData()
  const { state, owner, justification, expires, reason } = terms
  /** The date that "No end date" took away: it comes back when that is taken off again. */
  const [before, setBefore] = useState('')
  // "Needs review" is the absence of a decision, so it is not offered.
  const closed = data.states.filter((s) => !isUndecided(data, s) && s !== 'fixed' && !openDecisions.includes(s) && (s !== unreportedState || gone || state === s))
  const groups: [string, string[]][] = [
    [tr('Still open'), openDecisions],
    [tr('Waiting for {data} to confirm', { data: theScanners(data) }), ['fixed']],
    [tr('Closed'), closed],
  ]
  const rule = expiryRule(data, state)
  const endless = expires === noEnd
  const why = needsReason(data, terms, severe)
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field name={tr('Decision')}>
          <Select name="state" value={state} onChange={(e) => onChange(withState(data, e.target.value, terms))}>
            {groups.map(([name, states]) => (
              <optgroup key={name} label={name}>
                {states.map((s) => (
                  <option key={s} value={s} disabled={(forRule && !data.ruleStates.includes(s)) || (noFix && s === 'fixed')}>
                    {stateName(s)}
                  </option>
                ))}
              </optgroup>
            ))}
          </Select>
        </Field>
        <OwnerField owner={owner} onChange={(next) => onChange({ owner: next })} />
      </div>
      <p data-slot="decision-hint" className="-mt-1 min-h-5 text-[13px] text-muted">{hintFor(data, state, gone)}</p>
      {state === 'not-affected' && (
        <Field name={tr('Why not affected (optional)')}>
          <Select name="justification" value={justification} onChange={(e) => onChange({ justification: e.target.value })}>
            <option value="">{tr('No reason given')}</option>
            {Object.entries(data.justifications).map(([key, text]) => (
              <option key={key} value={key}>
                {text}
              </option>
            ))}
          </Select>
        </Field>
      )}
      {rule !== 'none' && (
        <div className="grid gap-1.5">
        <Field name={tr('Ends at 00:00 UTC')} hint={endless ? tr('It stays accepted until someone ends it, the severity rises or a fix is confirmed.') : rule === 'required' ? tr('An accepted risk is looked at again on this date.') : tr('Leave empty for no end date.')}>
          <Input type="date" name="expires" data-autofocus={focusEnd || undefined} required={rule === 'required' && !endless} disabled={endless} min={existing ? undefined : dayFromNow(1)} max={dayFromNow(data.maxExpiryDays)} value={endless ? '' : expires} onChange={(e) => onChange({ expires: e.target.value })} />
        </Field>
        {rule === 'required' && <NoEnd on={endless} onChange={(on) => {
          if (on) setBefore(expires)
          onChange({ expires: on ? noEnd : before || dayFromNow(data.defaultExpiryDays) })
        }} />}
        </div>
      )}
      <Field name={why ? tr('Reason') : tr('Note (optional)')} hint={[why && (endless ? tr('Required: it has no end date.') : data.reasonRequired === 'always' ? tr('Required: this closes findings without a fix.') : tr('Required: this closes critical or known exploited findings without a fix.')), data.teamReaders && tr('People who see only the hosts of their own team can read this too, so do not name hosts of other teams.')].filter(Boolean).join(' ') || undefined}>
        <Textarea name="reason" required={why} maxLength={1000} value={reason} onChange={(e) => onChange({ reason: e.target.value })} />
      </Field>
    </>
  )
}
