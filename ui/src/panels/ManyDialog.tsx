import { many, tr } from '@/lang'
import { rich, richMany } from '@/rich'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { approvalNote, newTerms, noEnd } from '@/decisions'
import { manyFile, usualChoice, usualSetDays, longestDays, shareText, type Choice } from '@/many'
import { closeDialog } from '@/panels'
import { FileLinks } from '@/parts/FileLinks'
import { LeftOut, SetCves } from '@/parts/SetParts'
import { Button } from '@/parts/ui/button'
import { Field, Input, Select, Textarea } from '@/parts/ui/form'
import { packageNamesQuery, refreshAndTell, undoSetAction, useData } from '@/queries'
import { kindNames, kindsOf, placesText } from '@/scanners'
import type { SetPreview } from '@/types'
import { dayFromNow, nameOf, num, plural, shortDate } from '@/words'
import { NoEnd, OwnerField } from './DecisionFields'
import { DialogFrame } from './DialogFrame'

interface Props {
  choice?: Choice
  /** The decision that this one goes on from. */
  again?: string
  reason?: string
}
/**
 * One decision for many findings, in two steps: what it is about, and then exactly what would be signed. The number stands in
 * the button. Nothing asks "have you read this": people learn to say yes without looking.
 */
export function ManyDialog({ choice: start = {}, again, reason: before = '' }: Props) {
  const data = useData()
  const [choice, setChoice] = useState<Choice>(() => usualChoice(start))
  const [expires, setExpires] = useState(() => dayFromNow(Math.min(usualSetDays, longestDays(choice, data.maxExpiryDays))))
  const [reason, setReason] = useState(before)
  const [owner, setOwner] = useState(() => newTerms(data, { owner: choice.team ?? data.user.groups?.[0] }).owner)
  const preview = useMutation({ mutationKey: ['decision'], mutationFn: api.previewSet })
  const save = useMutation({
    mutationKey: ['decision'],
    mutationFn: api.saveSet,
    onSuccess: (set) => {
      closeDialog()
      return refreshAndTell(set.state === 'waiting' ? many(set.count, '{n} finding sent for approval', '{n} findings sent for approval') : many(set.count, '{n} finding accepted', '{n} findings accepted'), undoSetAction(set.id))
    },
    // The error stays and says what changed; the list below it is the new one.
    onError: (e) => {
      if (e instanceof api.ConflictError) preview.mutate({ ...choice, expires })
    },
  })
  const shown = preview.data
  function send() {
    if (!shown) return preview.mutate({ ...choice, expires })
    if (shown.count) save.mutate({ ...choice, expires, owner, reason, again, fingerprint: shown.fingerprint })
  }
  function change(next: Choice) {
    const all = { ...choice, ...next }
    setChoice(all)
    const last = dayFromNow(longestDays(all, data.maxExpiryDays))
    if (expires !== noEnd && expires > last) setExpires(last)
    preview.reset()
  }
  function back() {
    preview.reset()
    save.reset()
  }
  const asks = approvalNote(data, 'risk-accepted')
  return (
    <DialogFrame
      title={tr('Accept many findings at once')}
      about={shown ? undefined : <span>{tr('It holds for the findings that are on the list when you save it, and for no others. Critical and known exploited ones are never on it.')}</span>}
      ok={!shown ? tr('Show the list') : shown.count ? many(shown.count, 'Accept {n} finding', 'Accept {n} findings') : tr('Nothing to accept')}
      busy={preview.isPending || save.isPending || (!!shown && !shown.count)}
      error={save.error ?? preview.error}
      onSubmit={send}
    >
      {shown ? (
        <>
          <Shown list={shown} choice={choice} onBack={() => !save.isPending && back()} />
          <OwnerField owner={owner} onChange={setOwner} />
          <Field name={tr('Reason')} hint={tr('Required. Auditors read it for every finding on the list.')}>
            <Textarea name="reason" required maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
          </Field>
          {asks && <p className="text-[13px] text-muted">{asks}</p>}
        </>
      ) : (
        <ChoiceFields choice={choice} onChange={change} expires={expires} onExpires={setExpires} />
      )}
    </DialogFrame>
  )
}

function ChoiceFields({ choice, onChange, expires, onExpires }: { choice: Choice; onChange: (next: Choice) => void; expires: string; onExpires: (day: string) => void }) {
  const data = useData()
  const { data: names = [] } = useQuery(packageNamesQuery)
  const kinds = kindsOf(data.kinds)
  const longest = longestDays(choice, data.maxExpiryDays)
  const endless = expires === noEnd
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field name={tr('Findings of')}>
          <Select name="subject" value={choice.noFix ? 'nofix' : 'package'} onChange={(e) => onChange(e.target.value === 'nofix' ? { noFix: true, package: undefined, severity: choice.severity === 'high' ? 'medium' : choice.severity } : { noFix: undefined, package: '' })}>
            <option value="package">{tr('One package')}</option>
            <option value="nofix">{tr('No fix known')}</option>
          </Select>
        </Field>
        <Field name={tr('Highest severity')}>
          <Select name="severity" value={choice.severity} onChange={(e) => onChange({ severity: e.target.value as Choice['severity'] })}>
            <option value="low">{tr('Up to Low')}</option>
            <option value="medium">{tr('Up to Medium')}</option>
            {!choice.noFix && <option value="high">{tr('Up to High')}</option>}
          </Select>
        </Field>
      </div>
      {!choice.noFix && (
        <Field name={tr('Package')} hint={tr('Its whole name, as on the page Packages.')}>
          <Input name="package" required maxLength={400} list="package-names" autoComplete="off" value={choice.package ?? ''} onChange={(e) => onChange({ package: e.target.value })} />
        </Field>
      )}
      <datalist id="package-names">
        {names.map((name) => (
          <option key={name} value={name} />
        ))}
      </datalist>
      {choice.noFix && <p className="-mt-1 text-[13px] text-muted">{tr('The scanners name no version that fixes these. That does not mean that there is none. As soon as one is known, a finding awaits review again.')}</p>}
      <div className="grid gap-3 sm:grid-cols-2">
        <Field name={tr('Host group')}>
          <Select name="group" value={choice.group ?? ''} onChange={(e) => onChange({ group: e.target.value || undefined })}>
            <option value="">{tr('All groups')}</option>
            {data.groups.map((g) => (
              <option key={g} value={g}>{g}</option>
            ))}
          </Select>
        </Field>
        {data.owners.length > 0 && (
          <Field name={tr('Owner team of the host')}>
            <Select name="team" value={choice.team ?? ''} onChange={(e) => onChange({ team: e.target.value || undefined })}>
              <option value="">{tr('All teams')}</option>
              {data.owners.map((o) => (
                <option key={o.id} value={o.id}>{o.name}</option>
              ))}
              <option value="none">{tr('No owner team')}</option>
            </Select>
          </Field>
        )}
        <Field name={tr('Operating system (optional)')} hint={tr('Such as Ubuntu 22.04 or Microsoft Windows 11.')}>
          <Input name="system" maxLength={200} value={choice.system ?? ''} onChange={(e) => onChange({ system: e.target.value || undefined })} />
        </Field>
        {kinds.length > 1 && (
          <Field name={tr('Only')}>
            <Select name="kind" value={choice.kind ?? ''} onChange={(e) => onChange({ kind: (e.target.value || undefined) as Choice['kind'] })}>
              <option value="">{tr('Everything')}</option>
              {kinds.map((k) => (
                <option key={k} value={k}>{kindNames[k][1]}</option>
              ))}
            </Select>
          </Field>
        )}
        <div className="grid gap-1.5">
        <Field name={tr('Ends at 00:00 UTC')} hint={endless ? tr('It stays accepted until someone ends it. What rises in severity or gets known as exploited awaits review again.') : many(longest, 'At most {n} day. Then all of it awaits review again.', 'At most {n} days. Then all of it awaits review again.')}>
          <Input type="date" name="expires" required={!endless} disabled={endless} min={dayFromNow(1)} max={dayFromNow(longest)} value={endless ? '' : expires} onChange={(e) => onExpires(e.target.value)} />
        </Field>
        <NoEnd on={endless} onChange={(on) => onExpires(on ? noEnd : dayFromNow(Math.min(usualSetDays, longest)))} />
        </div>
      </div>
    </>
  )
}

/** Exactly what would be signed. The first three lines are the ones that matter most, so they are at the top. */
function Shown({ list, choice, onBack }: { list: SetPreview; choice: Choice; onBack: () => void }) {
  const data = useData()
  const { count, cves, hosts, bySeverity, openThere, overdue, overdueThen, expires, criticalHosts, kinds, noFix, withoutEPSS } = list
  const levels = data.levels.flatMap((level, i) => (bySeverity[i] ? [`${num(bySeverity[i])} ${nameOf(level)}`] : [])).reverse()
  const share = shareText(count, openThere)
  const images = kinds.image ?? 0
  return (
    <div id="impact" role="status" className="grid gap-1.5 rounded-control border border-line-strong bg-raised px-3 py-2.5 text-[13px]">
      <strong data-slot="signed" className="text-sm font-semibold">
        {plural(count, 'finding')}
        {count > 0 && many(cves, ': {n} CVE on {kinds}', ': {n} CVEs on {kinds}', { kinds: placesText(kinds) })}
      </strong>
      {count > 0 && <span>{levels.join(', ')}. <span className="text-muted">{list.text}.</span></span>}
      <LeftOut left={list.leftOut} choice={choice} />
      {count > 0 && (
        <>
          <span className={share.most ? 'text-late' : undefined}>{richMany(hosts, 'This is {text} of everything that is open on it.', 'This is {text} of everything that is open on them.', { text: share.text })}</span>
          <span>{overdue ? many(overdue, '{n} is past due today', '{n} are past due today') : tr('None is past due today')}. {expires ? many(overdueThen, 'On {expires}, when it ends, {n} will be.', 'On {expires}, when it ends, {n} will be.', { expires: shortDate(expires), ...(!overdueThen && { n: tr('none') }) }) : tr('It has no end date: it stays accepted until someone ends it.')}</span>
          {criticalHosts > 0 && <span className="text-late">{rich('{x1} business-critical.', { x1: hosts === 1 ? tr('It is') : many(criticalHosts, '{n} of them is', '{n} of them are') })}</span>}
          {noFix > 0 && !choice.noFix && <span>{rich('For {noFix} no fix is known. They await review again as soon as one is.', { noFix: num(noFix) })}</span>}
          {withoutEPSS > 0 && <span className="text-muted">{richMany(withoutEPSS, 'For {n} CVE there is no value yet for the chance of an attack.', 'For {n} CVEs there is no value yet for the chance of an attack.', {  })}</span>}
          {images * 2 > hosts && <span className="text-late">{tr('Most of these are images. When one is built again, its findings await review again. For images that are built often, decide for any version of the image, one CVE at a time.')}</span>}
          <SetCves top={list.top} more={cves - list.top.length} on={list.topHosts} moreHosts={hosts - list.topHosts.length} />
        </>
      )}
      <span className="flex flex-wrap gap-x-4 gap-y-1 pt-1">
        <Button variant="link" data-action="back" onClick={onBack}>{tr('Change the choice')}</Button>
        {count > 0 && (
          <FileLinks link url={api.exportUrl('findings-to-accept.csv', manyFile(choice))} label={tr('All {count} as', { count: num(count) })} />
        )}
      </span>
      {count > 0 && <span className="font-medium">{richMany(count, 'Holds for these {n} finding and no others. New findings{x1} await review as always.', 'Holds for these {n} findings and no others. New findings{x1} await review as always.', { x1: choice.package ? ' ' + tr('of {package}', { package: choice.package }) : '' })}</span>}
    </div>
  )
}
