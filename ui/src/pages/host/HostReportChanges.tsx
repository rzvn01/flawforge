import { rich } from '@/rich'
import { many, tr } from '@/lang'
import { useQuery } from '@tanstack/react-query'
import { More } from '@/parts/More'
import { ErrorText } from '@/parts/ui/form'
import { hostReportChangesQuery } from '@/queries'
import type { HostDetail, ReportChange } from '@/types'
import { messageOf, momentWithYear, num, personOf } from '@/words'

const whole = { 'not-listed': tr(', because it is no longer listed'), 'left-out': tr(', because the settings of the connection leave it out now'), renamed: tr(', because it had a wrong name and is there with the right one now') }
/** What a report changed, in words. Another scanner can still have what is gone from the reports of this one. */
export function changedText({ scanner, new: added, gone, left, why }: Pick<ReportChange, 'scanner' | 'new' | 'gone' | 'left' | 'why'>) {
  const proof = left && (left === gone ? tr(', without proof of a fix') : tr(', {left} of them without proof of a fix', { left: num(left) }))
  return [added && many(added, '{n} new finding of {scanner}', '{n} new findings of {scanner}', { scanner }), gone && many(gone, '{n} finding gone from the reports of {scanner}{x2}{x3}', '{n} findings gone from the reports of {scanner}{x2}{x3}', { scanner, x2: proof || '', x3: why ? whole[why] : '' })].filter(Boolean).join('. ')
}

/** Who brought the reports that opened or closed findings here. Without one there is nothing to say. */
export function HostReportChanges({ host: { id, name } }: { host: HostDetail }) {
  const { data, error } = useQuery(hostReportChangesQuery(id))
  const rows = data?.items ?? []
  if (!error && !rows.length) return null
  return (
    <More id="reportchanges" title={tr('Reports that changed findings ({length}{x2})', { length: num(rows.length), x2: rows.length === 200 ? '+' : '' })}>
      {error && <ErrorText>{messageOf(error)}</ErrorText>}
      <ul className="grid gap-2">
        {rows.map((r, i) => (
          <li key={i} className="wrap-anywhere">
            {changedText(r)}
            <small className="block text-[13px] text-muted">{rich('{at}, brought by {x2}{x3}', { at: momentWithYear(r.at), x2: r.actor.startsWith('connection:') ? tr('the connection {name}', { name: r.name }) : personOf(r), x3: r.asset !== name && tr(', called {asset}', { asset: r.asset }) })}</small>
          </li>
        ))}
      </ul>
    </More>
  )
}
