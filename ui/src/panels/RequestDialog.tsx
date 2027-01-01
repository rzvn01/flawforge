import { rich } from '@/rich'
import { tr } from '@/lang'
import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { where } from '@/navigation'
import { closeDialog } from '@/panels'
import { Checkbox, Field, Input, Textarea } from '@/parts/ui/form'
import { onCurrent, refreshAndTell, useData } from '@/queries'
import type { CveDetail, ExceptionRequest } from '@/types'
import { dayFromNow, personOf } from '@/words'
import { DialogFrame } from './DialogFrame'

/** How many hosts one request names. */
const most = 200

/** Somebody who can only read asks the people who decide for an exception. Nothing about a finding changes by it. */
export function RequestDialog({ cve }: { cve: CveDetail }) {
  const data = useData()
  const hosts = cve.hosts.slice(0, most)
  // The host whose page is open is meant. With several, the person says which.
  const [chosen, setChosen] = useState(() => {
    const { page, params } = where.get()
    return new Set(hosts.filter((h) => hosts.length === 1 || (page === 'Host' && h.id === params.id)).map((h) => h.id))
  })
  const [reason, setReason] = useState('')
  const [until, setUntil] = useState(() => dayFromNow(data.defaultExpiryDays))
  const send = useMutation({
    mutationKey: ['request'],
    mutationFn: () => onCurrent(api.askException({ cve: cve.id, hosts: [...chosen], reason, until })),
    onSuccess: () => {
      closeDialog()
      return refreshAndTell(tr('Request sent. The answer comes under Decisions, Requests.'))
    },
  })
  const tick = (id: string, on: boolean) => {
    const next = new Set(chosen)
    if (on) next.add(id)
    else next.delete(id)
    setChosen(next)
  }
  return (
    <DialogFrame
      title={tr('Request an exception')}
      about={tr('{id}: the people who decide read your request and answer it. Until then nothing changes: the findings stay as they are, and so do their deadlines.', { id: cve.id })}
      ok={tr('Send request')}
      busy={send.isPending}
      error={send.error ?? (chosen.size ? undefined : tr('Choose at least one host.'))}
      onSubmit={() => chosen.size && send.mutate()}
    >
      <fieldset className="grid min-w-0 gap-1">
        <legend className="mb-1 text-sm font-semibold">{tr('Hosts')}</legend>
        <ul className="grid max-h-44 gap-1 overflow-auto rounded-control border p-2">
          {hosts.map((h) => (
            <li key={h.id}>
              <label className="flex min-w-0 items-center gap-2">
                <Checkbox name="host" value={h.id} checked={chosen.has(h.id)} onChange={(e) => tick(h.id, e.target.checked)} />
                <span className="min-w-0 wrap-anywhere">{h.name}</span>
              </label>
            </li>
          ))}
        </ul>
        {cve.hosts.length > most && <p className="text-xs text-muted">{rich('One request names up to {most} hosts. These are the first {most2} of this vulnerability.', { most, most2: most })}</p>}
      </fieldset>
      <Field name={tr('Why')} hint={tr('Up to 2,000 characters. The people who decide read it.')}>
        <Textarea name="reason" required maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
      </Field>
      <Field name={tr('Until')} hint={tr('Until when you need it. The approver can choose another date.')}>
        <Input name="until" type="date" required min={dayFromNow(0)} value={until} onChange={(e) => setUntil(e.target.value)} />
      </Field>
    </DialogFrame>
  )
}

/** Somebody who decides says no, and why. */
export function RefuseDialog({ request }: { request: ExceptionRequest }) {
  const { id, cve } = request
  const [reason, setReason] = useState('')
  const refuse = useMutation({
    mutationKey: ['request'],
    mutationFn: () => onCurrent(api.answerRequest({ id, reason })),
    onSuccess: () => {
      closeDialog()
      return refreshAndTell(tr('Request declined'))
    },
  })
  return (
    <DialogFrame title={tr('Decline request')} about={tr('{cve}, asked by {request}. Nothing about the findings changes. This is recorded in the audit trail.', { cve, request: personOf(request) })} ok={tr('Decline')} busy={refuse.isPending} error={refuse.error} onSubmit={refuse.mutate}>
      <Field name={tr('Why')} hint={tr('The requester sees this text.')}>
        <Textarea name="reason" required maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
      </Field>
    </DialogFrame>
  )
}
