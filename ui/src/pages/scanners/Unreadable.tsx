import { many, tr } from '@/lang'
import * as api from '@/api'
import { ask, report } from '@/messages'
import { Button } from '@/parts/ui/button'
import { refreshAndTell } from '@/queries'
import type { UnreadableReport } from '@/types'
import { lately, plural } from '@/words'

/** What is known about it. Often that is only its ID. */
const nameOf = ({ id, name, scanner }: UnreadableReport) => (name ? [scanner, name].filter(Boolean).join(': ') : tr('Report {id}', { id }))

/** Stored reports that cannot be read. Only administrators get them. */
export function UnreadableReports({ reports }: { reports: UnreadableReport[] }) {
  const one = reports.length === 1
  async function remove(r: UnreadableReport) {
    const text = tr('Do this when a new report about the same asset is there. Its findings do not count as fixed, and decisions stay stored.')
    if (!(await ask({ title: tr('Remove {r}?', { r: nameOf(r) }), text, ok: tr('Remove it') }))) return
    await api.removeAssets([r.id])
    await refreshAndTell(tr('Report removed'))
  }
  return (
    <section role="alert" data-slot="unreadable" className="grid gap-1 bg-warn-soft px-(--edge) py-2">
      <h2 className="font-medium text-warn">{one ? tr('1 stored report cannot be read') : many(reports.length, '{n} stored report cannot be read', '{n} stored reports cannot be read')}</h2>
      <p>{one ? tr('It stays in the database, but its findings are not in the lists. Nothing in it counts as fixed, and decisions stay. Upload the report again, then remove the damaged one here. What a connection reads comes back with its next scan.') : tr('They stay in the database, but their findings are not in the lists. Nothing in them counts as fixed, and decisions stay. Upload the reports again, then remove the damaged ones here. What a connection reads comes back with its next scan.')}</p>
      <ul className="grid gap-1">
        {reports.map((r) => (
          <li key={r.id} data-unreadable={r.id} className="flex flex-wrap items-center gap-x-3">
            <span className="min-w-0 wrap-anywhere">
              <b className="font-semibold">{nameOf(r)}</b>
              {r.cves !== undefined && `, ${plural(r.cves, 'CVE')}`}
              {r.since && tr(', since {since}', { since: lately(r.since) })}
            </span>
            <Button variant="link" className="text-[13px]" aria-label={tr('Remove {r}', { r: nameOf(r) })} onClick={() => void remove(r).catch(report)}>
              {tr('Remove')}
            </Button>
          </li>
        ))}
      </ul>
    </section>
  )
}
