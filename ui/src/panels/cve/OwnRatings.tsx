import { useMutation } from '@tanstack/react-query'
import { useState, type SyntheticEvent } from 'react'
import * as api from '@/api'
import { report } from '@/messages'
import { More, Quiet } from '@/parts/More'
import { Button } from '@/parts/ui/button'
import { ErrorText, OffFields, Select, Textarea } from '@/parts/ui/form'
import { whyNotAnalyst } from '@/parts/whyOff'
import { isSending, keepKeyboard, refresh, useData } from '@/queries'
import type { CveDetail, Level, OwnRating } from '@/types'
import { levels, messageOf, momentWithYear, nameOf, plural, personOf } from '@/words'

const where = (r: OwnRating) => (r.scope === 'all' ? 'all hosts' : r.scope === 'group' ? `host group ${r.value ?? ''}` : 'chosen hosts')

/** A rating of your own beside the one of the scanner. It can only be higher, and only the deadline follows it. */
export function OwnRatings({ cve, chosen }: { cve: CveDetail; chosen: ReadonlySet<string> }) {
  const data = useData()
  const ratings = cve.ratings ?? []
  const lowest = Math.min(...cve.hosts.map((h) => levels.indexOf(h.severity)))
  const higher = levels.filter((_, i) => i > lowest && i > 0)
  const groups = [...new Set(cve.hosts.map((h) => h.group).filter(Boolean))].sort()
  const picked = cve.hosts.filter((h) => chosen.has(h.id)).map((h) => h.id)
  const [severity, setSeverity] = useState<Level | ''>('')
  const [scope, setScope] = useState('all')
  const [reason, setReason] = useState('')
  const group = scope.startsWith('group:') ? scope.slice(6) : undefined
  const add = useMutation({
    mutationKey: ['rating'],
    mutationFn: () => api.rate(cve.id, { severity: severity as Level, scope: group !== undefined ? 'group' : scope, value: group, hosts: scope === 'selection' ? picked : undefined, reason: reason.trim() }),
    onSuccess: async () => {
      setReason('')
      setSeverity('')
      await refresh()
    },
  })
  function submit(e: SyntheticEvent) {
    e.preventDefault()
    if (severity && reason.trim() && !isSending('rating')) add.mutate()
  }
  const takeBack = (id: string) => keepKeyboard(() => api.unrate(cve.id, id).then(refresh))
  const off = whyNotAnalyst(data, 'set a custom rating')
  const notAdd = off ?? (!cve.hosts.length ? 'No host has this vulnerability any more' : !higher.length ? "The scanner's rating is the highest one already" : undefined)
  return (
    <More id="own-ratings" title={'Custom rating' + (ratings.length ? ` (${ratings.length})` : '')} open={ratings.length > 0}>
      {!ratings.length && <Quiet>None. The scanner's rating counts.</Quiet>}
      {ratings.map((r) => (
        <article key={r.id} data-slot="own-rating" className="border-b py-2 first:pt-0">
          <p className="flex justify-between gap-4">
            <strong className="font-semibold">
              Custom rating: {nameOf(r.severity)}, for {where(r)}
            </strong>
            <small className="flex gap-3 text-xs text-muted">
              {momentWithYear(r.at)}
              <Button variant="link" className="text-xs" data-unrate={r.id} disabled={!!off} title={off} onClick={(e) => e.detail < 2 && void takeBack(r.id).catch(report)}>
                Take back
              </Button>
            </small>
          </p>
          <p className="text-[13px] text-muted">
            By {personOf(r)}. Higher than the scanner's rating on {plural(r.hosts, 'host')} now.
          </p>
          <p className="break-words whitespace-pre-wrap">{r.reason}</p>
        </article>
      ))}
      <form data-slot="rating-form" className="mt-2" onSubmit={submit}>
        <OffFields why={notAdd}>
          <p className="text-[13px] text-muted">Rate it higher than the scanner does. Both ratings are shown, and the deadline follows the higher one. Nothing else changes.</p>
          <div className="flex flex-wrap gap-2">
            <Select name="severity" aria-label="Custom rating" required value={severity} onChange={(e) => setSeverity(e.target.value as Level)}>
              <option value="">Custom rating</option>
              {higher.map((l) => (
                <option key={l} value={l}>{nameOf(l)}</option>
              ))}
            </Select>
            <Select name="ratingScope" aria-label="For which hosts" value={scope} onChange={(e) => setScope(e.target.value)}>
              <option value="all">All hosts</option>
              {groups.map((g) => (
                <option key={g} value={'group:' + g}>Host group {g}</option>
              ))}
              {(picked.length > 0 || scope === 'selection') && <option value="selection">The {plural(picked.length, 'selected host')}</option>}
            </Select>
          </div>
          <Textarea name="reason" required maxLength={1000} rows={2} aria-label="Reason for your rating" placeholder="Why it is worse here than the scanner says" value={reason} onChange={(e) => setReason(e.target.value)} />
          <ErrorText>{add.error ? messageOf(add.error) : ''}</ErrorText>
          <Button type="submit" className="justify-self-end" aria-disabled={add.isPending || undefined}>
            Save rating
          </Button>
        </OffFields>
      </form>
    </More>
  )
}
