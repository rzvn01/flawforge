import { tr } from '@/lang'
import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { closeDialog } from '@/panels'
import { Field, Textarea } from '@/parts/ui/form'
import { report } from '@/messages'
import { decideSame, onCurrent, refreshAndTell, useData } from '@/queries'
import type { Decision } from '@/types'
import { stateName } from '@/decisions'
import { scopeText } from '@/pages/decisions/scopeText'
import { DialogFrame } from './DialogFrame'

const kinds = {
  Withdraw: { told: tr('It never takes effect.'), done: tr('Withdrawn') },
  Reject: { told: tr('It never takes effect. The author sees your note in the history of the CVE.'), done: tr('Rejected') },
  Revoke: { told: tr('The findings go back to Awaiting review, unless an earlier decision or a rule still covers them.'), done: tr('Decision revoked') },
}
/** Take back a decision in force, or one that still waits for approval. */
export function RevokeDialog({ decision }: { decision: Decision & { waiting?: boolean; own?: boolean; many?: unknown } }) {
  const { id, waiting, own, cve, state } = decision
  const { revision, approval, kinds: of } = useData()
  const [reason, setReason] = useState('')
  const verb = !waiting ? 'Revoke' : own ? 'Withdraw' : 'Reject'
  const { told, done } = kinds[verb]
  const about = verb === 'Revoke' && approval !== 'off' ? tr('An older decision that closed the findings does not come back: it needs a new approval.') : told
  const revoke = useMutation({
    mutationKey: ['decision'],
    mutationFn: () => onCurrent(api.revoke({ id, reason, revision })),
    onSuccess: () => {
      closeDialog()
      return refreshAndTell(done, verb === 'Revoke' && cve && !decision.many ? { label: tr('Undo'), run: () => void decideSame(id, cve).catch(report) } : undefined)
    },
  })
  return (
    <DialogFrame title={tr(verb + ' decision')} about={tr('{state}: {x2}. {about} This action is recorded in the audit log.', { state: stateName(state), x2: [cve, scopeText(decision, of)].filter(Boolean).join(', '), about })} ok={verb} busy={revoke.isPending} error={revoke.error} onSubmit={revoke.mutate}>
      <Field name={tr('Note (optional)')}>
        <Textarea name="reason" maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
      </Field>
    </DialogFrame>
  )
}
