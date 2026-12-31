import { placesText } from '@/scanners'
import { shortDate } from '@/words'
import type { Support, SupportCount } from '@/types'

/** What is known about the end of support, in words. */
export function supportText({ state, ends, paid, until, reason, depends }: Support) {
  const why = reason ? ': ' + reason : ''
  switch (state) {
    case 'paid':
      return `paid support until ${shortDate(until ?? ends)}${why}`
    case 'depends':
      return depends ?? ''
    case 'stays':
      return `${ends ? `support ended on ${shortDate(ends)}, stays` : 'stays'} without support until ${shortDate(until ?? ends)}${why}`
    case 'unknown':
      return 'not known'
    case 'ended':
      return `${paid ? 'paid ' : ''}support ended on ${shortDate((paid && until) || ends)}`
    default:
      return `${paid ? 'paid ' : ''}support ends on ${shortDate((paid && until) || ends)}${!paid && until ? `, then stays without support until ${shortDate(until)}${why}` : ''}`
  }
}

/** For a list of hosts: what needs work comes first, what an administrator knows about stands below. */
export function SupportLines({ support }: { support: SupportCount[] }) {
  const programs = support.some((s) => s.kind === 'program')
  return (
    <>
      {support.map((s) => (
        <p key={[s.name, s.state, s.until, s.reason].join()} data-support={s.state} className={['paid', 'stays', 'unknown'].includes(s.state) ? 'text-muted' : undefined}>
          {s.name}: {placesText(s.kinds)}{s.state === 'unknown' ? '. Whether they are supported is not known.' : ', ' + supportText(s)}
        </p>
      ))}
      <p className="text-[13px] text-muted">
        New flaws in what has no support are not fixed any more, or only with a contract. Plan to replace it.
        {programs && ' Programs are listed for Windows only: on Linux the distribution maintains them.'}
      </p>
    </>
  )
}
