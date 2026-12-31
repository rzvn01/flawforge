import { withoutAdvice } from '@/scanners'
import type { Reported } from '@/types'
import { momentWithYear, num, plural } from '@/words'

/** Why a report is not complete, and what that means for the findings it does not have. */
export function partialText(partial: string, kept = 0) {
  const stay = kept === 1 ? '1 finding of the last report is not in it. It stays until a complete report does not have it.' : `${plural(kept, 'finding')} of the last report are not in it. They stay until a complete report does not have them.`
  return `Not complete: ${withoutAdvice(partial).replace(/\.$/, '')}. ${kept ? stay : 'Nothing counts as gone because of it.'}`
}
/** A scan from the network only is usual. It is worth a word, because it sees less. */
export const signInText = (noSignIn: string, kept = 0) =>
  `${noSignIn}, so it saw only what the network shows.${kept ? ` ${plural(kept, 'finding')} that only a scan with sign-in has seen ${kept === 1 ? 'stays' : 'stay'}.` : ''}`

/** An image that no cluster lists any more. That is no fix, so it says so. */
export const stoppedText = (since: string) => `It no longer runs, or nothing has reported it since ${momentWithYear(since)}. It leaves by itself after some days. That does not count as a fix.`
/** How a report came here. */
export const originText = ({ received, by, from }: Pick<Reported, 'received' | 'by' | 'from'>) => (from ? 'read by FlawForge ' : 'uploaded ') + momentWithYear(received) + (by && !from ? ' by ' + by : '')

/** Of what is gone, how much nothing shows a repair of. */
export function leftText({ gone, left = 0, ignored = 0 }: { gone: number; left?: number; ignored?: number }) {
  const parts = []
  if (left) parts.push(`${left === gone ? (gone === 1 ? 'It is' : 'All of them are') : `${num(left)} of ${num(gone)} ${left === 1 ? 'is' : 'are'}`} no longer reported, but nothing proves a fix, so ${left === 1 ? 'it does' : 'they do'} not count as fixed.`)
  if (ignored) parts.push(`The scanner was told to leave out ${plural(ignored, 'CVE')}.`)
  return parts.join(' ')
}

/** What a person should know before sending a file again as complete. */
export function leavesText(assets: { critical?: number }[]) {
  const n = assets.reduce((all, a) => all + (a.critical ?? 0), 0)
  return n ? ` Up to ${n === 1 ? '1 critical, known exploited or unrated finding' : `${num(n)} critical, known exploited or unrated findings`} can then leave the open ones without a proof: as gone with the new version, not as fixed. With an image, findings of its earlier versions can leave, too.` : ''
}

/** How many names of entries without a CVE a report keeps. */
const mostNoCve = 20
/** What a report left out because it has no CVE number: how many entries, and what they are called instead. Empty when it left out nothing. */
export function noCveText(skipped = 0, names: string[] = []) {
  if (!skipped) return ''
  const left = skipped === 1 ? '1 entry has no CVE number and is left out' : `${num(skipped)} entries have no CVE number and are left out`
  if (!names.length) return `${left}. What ${skipped === 1 ? 'it is' : 'they are'} called is not known: the report gives no name, or it was read before FlawForge kept the names.`
  return `${left}. ${names.length >= mostNoCve ? `The first ${mostNoCve} names` : skipped === 1 ? 'It is called' : 'They are called'}: ${names.join(', ')}.`
}
