import { rich } from '@/rich'
import { stop, tr } from '@/lang'
import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { approvalNote, newTerms, noEnd, toSend } from '@/decisions'
import { closeDialog } from '@/panels'
import { openText, scopeText } from '@/pages/decisions/scopeText'
import { onCurrent, refreshAndTell, useData } from '@/queries'
import type { DecisionRow, Terms } from '@/types'
import { dayFromNow, nameOf, shortDate } from '@/words'
import { DecisionFields } from './DecisionFields'
import { DialogFrame } from './DialogFrame'

/** The usual length on top of what is left, but not beyond the longest decision. */
export function extendedEnd(expires: string | null | undefined, usual: number, longest: number) {
  const from = expires && expires > dayFromNow(0) ? Date.parse(expires) : Date.now()
  return new Date(Math.min(from + usual * 86400000, Date.parse(dayFromNow(longest)))).toISOString().slice(0, 10)
}

/** Edit or extend a decision in force. The new version keeps the scope, the severity and the hosts. */
export function ChangeDialog({ decision, extend }: { decision: DecisionRow; extend: boolean }) {
  const data = useData()
  const { id, cve, severity, state, owner, ownerGroup, justification, expires, reason } = decision
  const [terms, setTerms] = useState(() =>
    newTerms(data, {
      state,
      owner: data.owners.length ? ownerGroup : owner,
      justification: justification ?? '',
      expires: extend ? extendedEnd(expires, data.defaultExpiryDays, data.maxExpiryDays) : expires || (state === 'risk-accepted' ? noEnd : ''),
      reason: reason ?? '',
    }),
  )
  const save = useMutation({
    mutationKey: ['decision'],
    mutationFn: () => onCurrent(api.editDecision({ ...toSend(data, terms), id, revision: data.revision })),
    onSuccess: ({ waiting }) => {
      closeDialog()
      return refreshAndTell(waiting ? tr('Sent for approval. The earlier version stays in force until then.') : extend ? tr('Decision extended {x1}', { x1: (terms.expires === noEnd ? tr('without an end date') : tr('to {expires}', { expires: shortDate(terms.expires) })) }) : tr('Decision updated'))
    },
  })
  const change = (next: Partial<Terms>) => setTerms({ ...terms, ...next })
  return (
    <DialogFrame
      title={extend ? tr('Extend decision') : tr('Edit decision')}
      about={
        <>{rich('{strong}{x1}; the earlier version stays in the history.', { strong: <strong className="font-semibold">{[cve, scopeText(decision, data.kinds), openText(decision), nameOf(severity ?? '')].filter(Boolean).join(', ')}</strong>, x1: stop() + (decision.scope === 'image' ? tr('It stays for any version of the image') : decision.future ? tr('The rule stays for the same group, also for hosts that come later') : tr('The hosts stay the same')) })}</>
      }
      ok={approvalNote(data, terms.state) ? tr('Send for approval') : extend ? tr('Extend') : tr('Save changes')}
      busy={save.isPending}
      error={save.error}
      onSubmit={save.mutate}
    >
      <DecisionFields terms={terms} onChange={change} noFix={decision.scope === 'image'} existing severe={!!decision.kev || severity === 'critical'} focusEnd={extend} />
    </DialogFrame>
  )
}
