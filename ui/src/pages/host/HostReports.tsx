import { tr } from '@/lang'
import { rich } from '@/rich'
import { cn } from '@/lib/cn'
import { dialog } from '@/panels'
import { More } from '@/parts/More'
import { Button } from '@/parts/ui/button'
import { whyNotAdmin } from '@/parts/whyOff'
import { useData } from '@/queries'
import type { HostDetail } from '@/types'
import { momentWithYear, num, shortName } from '@/words'
import { partialText, signInText, stoppedText } from '../scanners/texts'

/** What scanners reported about this host, image or app, and what is wrong with it. */
export function HostReports({ host }: { host: HostDetail }) {
  const data = useData()
  const { reportDays } = data
  const off = whyNotAdmin(data, tr('change a report'))
  const { reports = [], kind, scanners = [] } = host
  if (!reports.length) return null
  // Wazuh or another report is about it too.
  const joined = reports.length > 1 || scanners.length > 1
  return (
    <More id="reports" open title={tr('Reports of scanners ({length})', { length: num(reports.length) })}>
      <ul className="grid gap-3">
        {reports.map((r) => (
          <li key={r.id} data-report={r.id}>
            <p className="flex flex-wrap items-baseline gap-x-4">
              <strong className="font-semibold">{r.scanner}{r.version && ' ' + r.version}</strong>
              <span className={cn('text-muted', r.old && 'text-late')}>{rich('Scanned {scanned}{x2}', { scanned: momentWithYear(r.scanned), x2: r.old && tr(', no new report for {reportDays} days or more', { reportDays }) })}</span>
              <Button variant="link" data-change={r.id} disabled={!!off} title={off} aria-label={tr('Change the report of {scanner}', { scanner: r.scanner })} onClick={() => dialog.set({ kind: 'asset', asset: { id: r.id, scanner: r.scanner, name: r.name, kind, host: host.id, shown: host.name, joined } })}>
                {tr('Change#verb')}
              </Button>
            </p>
            {r.stopped && <p data-slot="stopped" className="text-[13px] wrap-anywhere text-muted">{stoppedText(r.stopped)}</p>}
            {r.partial && <p className="text-[13px] wrap-anywhere text-warn">{partialText(r.partial, r.kept)}</p>}
            {!r.partial && r.noSignIn && <p className="text-[13px] wrap-anywhere text-muted">{signInText(r.noSignIn, r.kept)}</p>}
            <p className="text-[13px] wrap-anywhere text-muted">{[r.name !== host.name ? tr('There it is called {name}', { name: r.name }) : shortName(r.name) !== r.name && tr('Its whole name is {name}', { name: r.name }), r.address && tr('Address {address}', { address: r.address }), r.os].filter(Boolean).join('. ')}</p>
            {!!r.used?.length && (
              <div className="text-[13px]">
                {r.stopped ? tr('Ran in:') : tr('Runs in:')}
                <ul className="list-disc pl-5 text-muted">
                  {r.used.map((place) => (
                    <li key={place} className="wrap-anywhere">{place}</li>
                  ))}
                </ul>
              </div>
            )}
          </li>
        ))}
      </ul>
    </More>
  )
}
