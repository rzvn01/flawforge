import { tr } from '@/lang'
import { rich } from '@/rich'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { ask, notify, report } from '@/messages'
import { Button } from '@/parts/ui/button'
import { Checkbox, ErrorText, Field, Input, Textarea } from '@/parts/ui/form'
import { whyNotAnalyst } from '@/parts/whyOff'
import { acceptedChecksQuery, client, useData } from '@/queries'
import { dayFromNow, messageOf, momentWithYear, personOf, shortDate } from '@/words'

const readAgain = () => client.invalidateQueries({ queryKey: acceptedChecksQuery.queryKey })

/** Some settings have to stay. Somebody says so once, with a reason and mostly with an end. It is no decision about a finding: nothing closes by it. */
export function AcceptedSetting({ check }: { check: string }) {
  const data = useData()
  const { data: all, error } = useQuery({ ...acceptedChecksQuery, enabled: !data.user.teamReader })
  const [open, setOpen] = useState(false)
  const accepted = all?.items.find((a) => a.key === check)
  const off = data.demo ? tr('This is off in the demo') : whyNotAnalyst(data, tr('accept a setting'))
  async function back() {
    if (!(await ask({ title: tr('Correct this setting again?'), text: tr('It is no longer accepted. The audit trail keeps who accepted it and why.'), ok: tr('Correct again') }))) return
    await api.returnCheck(check)
    await readAgain()
    notify(tr('The setting is to be corrected again'))
  }
  if (data.user.teamReader) return null
  return (
    <section data-slot="accepted-setting">
      <h3 className="mb-1 font-semibold">{tr('If it has to stay')}</h3>
      <ErrorText>{error ? messageOf(error) : ''}</ErrorText>
      {accepted ? (
        <>
          <p>{rich('{strong} by {accepted}, {at}: {reason}', { strong: <strong className="font-medium">{accepted.over ? tr('Accepted until {x1}, which is over', { x1: shortDate(accepted.until ?? '') }) : accepted.until ? tr('Accepted until {until}', { until: shortDate(accepted.until) }) : tr('Accepted without an end date')}</strong>, accepted: personOf(accepted), at: momentWithYear(accepted.at), reason: accepted.reason })}</p>
          <p className="mt-2 flex gap-2">
            <Button disabled={!!off} title={off} onClick={() => setOpen(!open)}>{tr('Change')}</Button>
            <Button data-action="return-check" disabled={!!off} title={off} onClick={() => void back().catch(report)}>{tr('Correct again')}</Button>
          </p>
        </>
      ) : (
        <Button data-action="accept-check" aria-expanded={open} disabled={!!off} title={off ?? tr('Record why this setting stays as it is')} onClick={() => setOpen(!open)}>{tr('Accept this setting')}</Button>
      )}
      {open && <AcceptForm check={check} reason={accepted?.reason} done={() => setOpen(false)} />}
    </section>
  )
}

function AcceptForm({ check, reason: before = '', done }: { check: string; reason?: string; done: () => void }) {
  const { defaultExpiryDays, maxExpiryDays } = useData()
  const [reason, setReason] = useState(before)
  const [until, setUntil] = useState(dayFromNow(defaultExpiryDays))
  const [endless, setEndless] = useState(false)
  const save = useMutation({
    mutationFn: () => api.acceptCheck(check, { reason, ...(!endless && { until }) }),
    onSuccess: async () => {
      await readAgain()
      done()
      notify(tr('Setting accepted'))
    },
  })
  return (
    <form className="mt-3 grid gap-3" onSubmit={(e) => { e.preventDefault(); if (!save.isPending) save.mutate() }}>
      <Field name={tr('Reason')} hint={tr('Required, for all hosts with this setting. Auditors read it.')}>
        <Textarea name="reason" required maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
      </Field>
      <Field name={tr('Ends at 00:00 UTC')} hint={tr('Then it is to be corrected again.')}>
        <Input type="date" name="until" required={!endless} disabled={endless} min={dayFromNow(1)} max={dayFromNow(maxExpiryDays)} value={endless ? '' : until} onChange={(e) => setUntil(e.target.value)} />
      </Field>
      <label className="flex w-fit items-center gap-2"><Checkbox name="endless" checked={endless} onChange={(e) => setEndless(e.target.checked)} />{' '}{tr('No end date')}</label>
      <ErrorText>{save.error ? messageOf(save.error) : ''}</ErrorText>
      <Button type="submit" variant="primary" className="justify-self-start" aria-disabled={save.isPending || undefined}>{tr('Accept')}</Button>
    </form>
  )
}
