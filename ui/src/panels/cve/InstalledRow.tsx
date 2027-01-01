import { tr } from '@/lang'
import { useQuery } from '@tanstack/react-query'
import { ClipboardCopy } from 'lucide-react'
import type { ReactNode } from 'react'
import { linkToCve } from '@/address'
import { copyText } from '@/pages/plan/copyText'
import { Button } from '@/parts/ui/button'
import { ErrorText } from '@/parts/ui/form'
import { RowBelow, WideCell } from '@/parts/ui/table'
import { useData, whyQuery } from '@/queries'
import { stateName } from '@/decisions'
import { hasSeveral, wazuh } from '@/scanners'
import type { CveHost, Why } from '@/types'
import { messageOf, shortDate } from '@/words'
import { lookText, notKnown, reasonText, saysText } from './whyText'

/** Under the row of a host: why it has the CVE, as text for a colleague too. */
export function InstalledRow({ cve, host }: { cve: string; host: CveHost }) {
  const { data: why, error } = useQuery(whyQuery(cve, host.id))
  return (
    <RowBelow data-slot="installed" className="bg-raised">
      <WideCell className="py-2.5">{why ? <Reasons why={why} /> : error ? <ErrorText>{messageOf(error)}</ErrorText> : <p className="text-[13px] text-muted">{tr('Asking the scanners…')}</p>}</WideCell>
    </RowBelow>
  )
}

function Reasons({ why }: { why: Why }) {
  const several = hasSeveral(useData())
  const name = tr('Why {name} has {cve}', { name: why.name, cve: why.cve })
  return (
    <section aria-label={name} className="grid gap-2.5 text-[13px] wrap-anywhere">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <h3 className="min-w-0 font-semibold">{name}</h3>
        <Button size="small" data-action="copywhy" className="ml-auto bg-pane max-sm:ml-0" onClick={() => void copyText(reasonText(why, stateName(why.state), location.origin + linkToCve(why.cve)))}>
          <ClipboardCopy />
          {tr('Copy as text')}
        </Button>
      </div>
      <ul className="grid gap-2">
        {why.packages.map((p, i) => (
          <li key={i} data-package={p.pkg}>
            <dl className="grid gap-x-5 max-sm:grid-cols-[84px_minmax(0,1fr)] sm:flex sm:flex-wrap [&_dd]:min-w-0 [&_dt]:text-muted [&>div]:flex [&>div]:gap-1.5 max-sm:[&>div]:contents">
              {(several || p.scanner !== wazuh) && <Part name={tr('Found by')} value={p.scanner + (p.kept ? tr(', but not in its last report') : '')} />}
              <Part name={tr('Package')} value={p.pkg || notKnown} />
              <Part name={tr('Installed')} value={p.version || notKnown} />
              <Part name={tr('Fixed in')} value={saysText(p)} />
              <Part name={tr('Where')} value={p.where?.join(', ') ?? notKnown} />
            </dl>
          </li>
        ))}
      </ul>
      <dl className="grid gap-x-5 gap-y-0.5 max-sm:grid-cols-[84px_minmax(0,1fr)] sm:flex sm:flex-wrap [&_dd]:min-w-0 [&_dt]:text-muted [&>div]:flex [&>div]:gap-1.5 max-sm:[&>div]:contents">
        <Part name={tr('First seen')} value={tr('{day}. The deadline counts from this day', { day: shortDate(why.seen) })} />
        <Part name={tr('Last look')} value={why.looks.map(lookText).join('; ') || notKnown} />
      </dl>
      {why.stale && <p className="text-warn">{why.stale}</p>}
      <Lines title={tr('What closes it')} lines={why.closes} />
      <Lines title={tr('Not known')} lines={why.unknown} />
    </section>
  )
}
const Part = ({ name, value }: { name: string; value: ReactNode }) => (
  <div>
    <dt>{name}</dt>
    <dd>{value}</dd>
  </div>
)
const Lines = ({ title, lines }: { title: string; lines: string[] }) =>
  lines.length > 0 && (
    <div>
      <h4 className="font-medium">{title}</h4>
      <ul className="list-disc pl-4.5">
        {lines.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
    </div>
  )
