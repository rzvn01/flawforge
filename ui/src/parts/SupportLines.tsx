import { rich } from '@/rich'
import { tr } from '@/lang'
import { placesText } from '@/scanners'
import { shortDate } from '@/words'
import type { Support, SupportCount } from '@/types'

/** What is known about the end of support, in words. */
export function supportText({ state, ends, paid, until, reason, depends }: Support) {
  const why = reason ? ': ' + reason : ''
  switch (state) {
    case 'paid':
      return tr('paid support until {x1}{why}', { x1: shortDate(until ?? ends), why })
    case 'depends':
      return depends ?? ''
    case 'stays':
      return ends ? tr('support ended on {ends}, stays without support until {until}{why}', { ends: shortDate(ends), until: shortDate(until ?? ends), why }) : tr('stays without support until {until}{why}', { until: shortDate(until ?? ends), why })
    case 'unknown':
      return tr('not known')
    case 'ended':
      return tr(paid ? 'paid support ended on {day}' : 'support ended on {day}', { day: shortDate((paid && until) || ends) })
    default:
      return tr(paid ? 'paid support ends on {day}{then}' : 'support ends on {day}{then}', { day: shortDate((paid && until) || ends), then: !paid && until ? tr(', then stays without support until {until}{why}', { until: shortDate(until), why }) : '' })
  }
}

/** For a list of hosts: what needs work comes first, what an administrator knows about stands below. */
export function SupportLines({ support }: { support: SupportCount[] }) {
  const programs = support.some((s) => s.kind === 'program')
  return (
    <>
      {support.map((s) => (
        <p key={[s.name, s.state, s.until, s.reason].join()} data-support={s.state} className={['paid', 'stays', 'unknown'].includes(s.state) ? 'text-muted' : undefined}>
          {s.state === 'unknown' ? tr('{name}: {hosts}. Whether they are supported is not known.', { name: s.name, hosts: placesText(s.kinds) }) : tr('{name}: {hosts}, {support}', { name: s.name, hosts: placesText(s.kinds), support: supportText(s) })}
        </p>
      ))}
      <p className="text-[13px] text-muted">{rich('New flaws in what has no support are not fixed any more, or only with a contract. Plan to replace it.{x1}', { x1: programs && ' ' + tr('Programs are listed for Windows only: on Linux the distribution maintains them.') })}</p>
    </>
  )
}
