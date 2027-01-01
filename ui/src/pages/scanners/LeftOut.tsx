import { many, tr } from '@/lang'
import { More } from '@/parts/More'
import type { Reported } from '@/types'
import { noCveText } from './texts'

/** Which reports of this page left out entries without a CVE number, and what those entries are called. Nothing when none did. */
export function LeftOut({ rows }: { rows: Reported[] }) {
  const some = rows.filter((a) => a.skipped)
  if (!some.length) return null
  const entries = some.reduce((n, a) => n + (a.skipped ?? 0), 0)
  return (
    <div data-slot="no-cve" className="shrink-0 px-(--edge)">
      <More id="no-cve" title={many(entries, 'Left out without a CVE: {n} entry', 'Left out without a CVE: {n} entries')}>
        <ul className="flex flex-col gap-1.5 text-[13px]">
          {some.map((a) => (
            <li key={a.id} data-name={a.name} className="wrap-anywhere">
              <span className="font-semibold">{a.name || tr('Without a name')}</span>{' '}
              <span className="text-muted">({a.scanner})</span>: {noCveText(a.skipped, a.noCve)}
            </li>
          ))}
        </ul>
      </More>
    </div>
  )
}
