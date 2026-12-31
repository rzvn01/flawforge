import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { closeDialog } from '@/panels'
import { Field, Textarea } from '@/parts/ui/form'
import { refreshAndTell } from '@/queries'
import { plural } from '@/words'
import { DialogFrame } from './DialogFrame'

export interface SetToEnd {
  id: string
  verb: 'Revoke' | 'Withdraw' | 'Reject'
  holds: number
}
/** Takes one decision for many findings back, or a request for one: always all of it. */
export function EndSetDialog({ set: { id, verb, holds } }: { set: SetToEnd }) {
  const [reason, setReason] = useState('')
  const end = useMutation({
    mutationKey: ['decision'],
    mutationFn: () => api.endSet(id, reason),
    onSuccess: () => {
      closeDialog()
      return refreshAndTell({ Revoke: 'Decision revoked', Withdraw: 'Withdrawn', Reject: 'Rejected' }[verb])
    },
  })
  const about = verb === 'Revoke' ? `${plural(holds, 'finding')} will await review again, with ${holds === 1 ? 'its' : 'their'} first day. What was fixed stays fixed. To take out one CVE only, decide on that CVE: such a decision always counts more.` : 'It never takes effect.'
  return (
    <DialogFrame title={verb + ' the decision for many findings'} about={about} ok={verb} busy={end.isPending} error={end.error} onSubmit={end.mutate}>
      <Field name="Note (optional)">
        <Textarea name="reason" maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
      </Field>
    </DialogFrame>
  )
}
