import { useQuery } from '@tanstack/react-query'
import { cn } from '@/lib/cn'
import { cveChangesQuery } from '@/queries'
import { countKinds, kindOfId, placesText } from '@/scanners'
import { changeName, foundText, whyText } from '@/changes'
import type { Change } from '@/types'
import { daysText, nameOf, num, shortDate } from '@/words'
import { More } from '@/parts/More'
import { NotLoaded } from './NotLoaded'

function titleFor(rows: Change[]) {
  if (!rows.length) return 'No confirmed fixes yet'
  const fixed = rows.filter((x) => x.kind === 'fixed')
  const back = rows.filter((x) => x.kind === 'reopened').length
  const left = rows.length - fixed.length - back
  return `Fixed on ${placesText(countKinds(fixed.map((x) => ({ kind: kindOfId(x.host) }))))}${back ? ', reopened on ' + num(back) : ''}${left ? ', without proof on ' + num(left) : ''}${rows.length === 200 ? ' (latest 200)' : ''}`
}

/** Where the CVE was fixed and where it came back. */
export function Changes({ id }: { id: string }) {
  const { data, error, errorUpdateCount, refetch } = useQuery(cveChangesQuery(id))
  return (
    <More id="cvechanges" title={data ? titleFor(data.items) : 'Fixed and reopened'} open={errorUpdateCount > 0}>
      {!data && error && <NotLoaded what="Fixes" error={error} again={refetch} />}
      <ul className="grid gap-1 text-[13px]">
        {data?.items.map((x) => (
          <li key={x.host + x.day + x.kind} className="flex flex-wrap gap-x-3">
            <span className="w-24 shrink-0 text-muted">{shortDate(x.day)}</span>
            <span className={cn('w-20 shrink-0', x.kind === 'reopened' && 'text-late')}>{changeName(x)}</span>
            <b className="max-w-full min-w-0 font-figures font-semibold wrap-anywhere">{x.name}</b>
            <span className="text-muted">
              {x.pkg && x.pkg + ', '}
              {nameOf(x.severity)}
              {x.kind !== 'unreported' && x.days != null && ', ' + daysText(x.days)}
              {x.by && ', ' + foundText(x)}
              {x.why && ', ' + whyText(x.why)}
              {x.proof && ', ' + x.proof}
              {x.days != null && x.ontime === false && <span className="text-late">, deadline missed</span>}
            </span>
          </li>
        ))}
      </ul>
    </More>
  )
}
