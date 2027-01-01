import { CircleHelp, Globe, Shield, Star, TriangleAlert } from 'lucide-react'
import { withoutAdvice } from '@/scanners'
import type { Host } from '@/types'
import { kernelGapHost, notJudgedHost, uncheckedHost, unsureHost } from '@/unchecked'

/** What the host facts say and whether its agent or a report is out of date, as small marks with the full text on hover. */
export function HostMarks({ host: { context, stale: why, uncheckedSystem, unsureSystem, notJudged, kernelGap } }: { host: Pick<Host, 'context' | 'stale' | 'uncheckedSystem' | 'unsureSystem' | 'notJudged' | 'kernelGap'> }) {
  const stale = why && withoutAdvice(why)
  const control = context?.control && 'Compensating control: ' + context.control
  const certain = [uncheckedSystem ? uncheckedHost(uncheckedSystem) : notJudged && notJudgedHost(notJudged), kernelGap && kernelGapHost].filter(Boolean).join(' ')
  const unchecked = certain || (unsureSystem && unsureHost(unsureSystem))
  return (
    <span data-slot="host-marks" className="inline-flex shrink-0 gap-1 align-[-2px] not-empty:ml-1.5 [&_svg]:size-3.5">
      {context?.critical && <Star role="img" aria-label="Business-critical: shorter deadlines" className="text-high"><title>Business-critical: shorter deadlines</title></Star>}
      {context?.exposed && <Globe role="img" aria-label="Reachable from the internet" className="text-high"><title>Reachable from the internet</title></Globe>}
      {control && <Shield role="img" aria-label={control} className="text-muted"><title>{control}</title></Shield>}
      {stale && <TriangleAlert role="img" aria-label={stale} className="text-warn"><title>{stale}</title></TriangleAlert>}
      {unchecked && <CircleHelp role="img" aria-label={unchecked} className={certain ? 'text-warn' : 'text-muted'}><title>{unchecked}</title></CircleHelp>}
    </span>
  )
}
