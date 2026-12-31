import type { RefusedAsset } from '@/types'
import { momentWithYear, plural } from '@/words'

/** Assets whose reports were refused today because their history of the day is full. Only administrators get them. */
export function RefusedReports({ assets }: { assets: RefusedAsset[] }) {
  return (
    <section role="alert" data-slot="reports-refused" className="grid gap-1 bg-warn-soft px-(--edge) py-2">
      <h2 className="font-medium text-warn">Reports about {plural(assets.length, 'asset')} were refused today</h2>
      <p>
        They would have changed more findings than the history takes for one asset in a day (HISTORY_LINES_A_DAY). Nothing of a refused report was stored: no finding counts as fixed, and the asset is as the last accepted report left it. Look at who hands them in when a scanner should not change that much.
      </p>
      <ul className="grid gap-1">
        {assets.map((a) => (
          <li key={a.asset} data-refused={a.asset} className="min-w-0 wrap-anywhere">
            <b className="font-semibold">{a.asset}</b>, {plural(a.times, 'report')}, the last one {momentWithYear(a.last)}. Its reports are imported again from {momentWithYear(a.until)}.
          </li>
        ))}
      </ul>
    </section>
  )
}
