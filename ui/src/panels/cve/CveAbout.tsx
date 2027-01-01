import { many, stop, tr } from '@/lang'
import { ExternalLink } from 'lucide-react'
import type { ReactNode } from 'react'
import { PartNotForRole } from '@/pages/NotForRole'
import { useData } from '@/queries'
import { countKinds, manyOf } from '@/scanners'
import type { CveDetail, CveInfo } from '@/types'
import { localDay } from '@/words'
import { Changes } from './Changes'
import { Comments } from './Comments'
import { History } from './History'
import { OwnRatings } from './OwnRatings'
import { Tickets } from './Tickets'

/** What is known, said and decided about the CVE. Without `info` the index has not answered yet, or `failed` says why it cannot. */
export function CveAbout({ cve, info, failed, chosen }: { cve: CveDetail; info?: CveInfo | null; failed?: ReactNode; chosen: ReadonlySet<string> }) {
  const { tickets, user } = useData()
  if (user.teamReader) {
    return (
      <>
        <PartNotForRole what={tr('The description, installed versions, comments, tickets and fixes are')} />
        <div className="mt-3 border-b">
          <History cve={cve} history={cve.history} />
        </div>
      </>
    )
  }
  return (
    <>
      {info === undefined && (failed || <p className="text-muted">{tr('Loading description and installed versions…')}</p>)}
      {info && <Description cve={cve} info={info} />}
      <div className="mt-3 border-b">
        <Changes id={cve.id} />
        <History cve={cve} history={cve.history} />
        <Comments id={cve.id} />
        <OwnRatings cve={cve} chosen={chosen} />
        {tickets !== 'off' && <Tickets cve={cve} />}
      </div>
    </>
  )
}

function Description({ cve, info }: { cve: CveDetail; info: CveInfo }) {
  const { description, published, source, evaluating, links } = info
  const facts = [
    published && tr('Published {published}', { published: localDay(published) }),
    cvssText(cve, info),
    source && tr('Source: {source}', { source }),
    evaluating && many(evaluating, '{n} record still under evaluation in Wazuh', '{n} records still under evaluation in Wazuh'),
  ]
  return (
    <div data-slot="cve-info" className="grid gap-1.5">
      {description && <p>{description}</p>}
      <p className="text-[13px] text-muted">{facts.filter(Boolean).join(stop())}</p>
      <p className="flex flex-wrap gap-x-4 gap-y-1">
        {links?.filter((link) => URL.canParse(link)).map((link) => (
          <a key={link} target="_blank" rel="noopener noreferrer" href={link} className="inline-flex items-center gap-1.5 text-[13px] text-action underline-offset-3 hover:underline">
            <ExternalLink className="size-3.5" />
            {new URL(link).hostname}
          </a>
        ))}
      </p>
    </div>
  )
}
/** Scanners score a CVE per finding, so hosts can differ: say the range instead of one record's score. */
function cvssText({ hosts }: CveDetail, { cvss }: CveInfo) {
  const version = cvss?.version ? ` (v${cvss.version})` : ''
  const scores = hosts.flatMap((h) => h.cvss ?? [])
  if (!scores.length) return cvss && `CVSS ${cvss.base}${version}`
  const low = Math.min(...scores).toFixed(1)
  const high = Math.max(...scores).toFixed(1)
  return low === high ? `CVSS ${high}${version}` : tr('CVSS {low} to {high} across {x3}{version}', { low, high, x3: manyOf(countKinds(hosts)), version })
}
