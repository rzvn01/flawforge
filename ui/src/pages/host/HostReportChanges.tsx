import { useQuery } from '@tanstack/react-query'
import { More } from '@/parts/More'
import { ErrorText } from '@/parts/ui/form'
import { hostReportChangesQuery } from '@/queries'
import type { HostDetail, ReportChange } from '@/types'
import { messageOf, momentWithYear, num, personOf, plural } from '@/words'

const whole = { 'not-listed': ', because it is no longer listed', 'left-out': ', because the settings of the connection leave it out now', renamed: ', because it had a wrong name and is there with the right one now' }
/** What a report changed, in words. Another scanner can still have what is gone from the reports of this one. */
export function changedText({ scanner, new: added, gone, left, why }: Pick<ReportChange, 'scanner' | 'new' | 'gone' | 'left' | 'why'>) {
  const proof = left && (left === gone ? ', without proof of a fix' : `, ${num(left)} of them without proof of a fix`)
  return [added && plural(added, 'new finding') + ' of ' + scanner, gone && `${plural(gone, 'finding')} gone from the reports of ${scanner}${proof || ''}${why ? whole[why] : ''}`].filter(Boolean).join('. ')
}

/** Who brought the reports that opened or closed findings here. Without one there is nothing to say. */
export function HostReportChanges({ host: { id, name } }: { host: HostDetail }) {
  const { data, error } = useQuery(hostReportChangesQuery(id))
  const rows = data?.items ?? []
  if (!error && !rows.length) return null
  return (
    <More id="reportchanges" title={`Reports that changed findings (${num(rows.length)}${rows.length === 200 ? '+' : ''})`}>
      {error && <ErrorText>{messageOf(error)}</ErrorText>}
      <ul className="grid gap-2">
        {rows.map((r, i) => (
          <li key={i} className="wrap-anywhere">
            {changedText(r)}
            <small className="block text-[13px] text-muted">{momentWithYear(r.at)}, brought by {r.actor.startsWith('connection:') ? 'the connection ' + r.name : personOf(r)}{r.asset !== name && ', called ' + r.asset}</small>
          </li>
        ))}
      </ul>
    </More>
  )
}
