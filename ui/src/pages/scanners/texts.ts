import { many, tr } from '@/lang'
import { withoutAdvice } from '@/scanners'
import type { Reported } from '@/types'
import { momentWithYear, num } from '@/words'

/** Why a report is not complete, and what that means for the findings it does not have. */
export function partialText(partial: string, kept = 0) {
  const stay = kept === 1 ? tr('1 finding of the last report is not in it. It stays until a complete report does not have it.') : many(kept, '{n} finding of the last report are not in it. They stay until a complete report does not have them.', '{n} findings of the last report are not in it. They stay until a complete report does not have them.')
  return tr('Not complete: {x1}. {x2}', { x1: withoutAdvice(partial).replace(/\.$/, ''), x2: kept ? stay : tr('Nothing counts as gone because of it.') })
}
/** A scan from the network only is usual. It is worth a word, because it sees less. */
export const signInText = (noSignIn: string, kept = 0) =>
  tr('{noSignIn}, so it saw only what the network shows.{x2}', { noSignIn, x2: kept ? ' ' + many(kept, '{n} finding that only a scan with sign-in has seen stays.', '{n} findings that only a scan with sign-in has seen stay.') : '' })

/** An image that no cluster lists any more. That is no fix, so it says so. */
export const stoppedText = (since: string) => tr('It no longer runs, or nothing has reported it since {since}. It leaves by itself after some days. That does not count as a fix.', { since: momentWithYear(since) })
/** How a report came here. */
export const originText = ({ received, by, from }: Pick<Reported, 'received' | 'by' | 'from'>) => (from ? tr('read by FlawForge') : tr('uploaded')) + ' ' + momentWithYear(received) + (by && !from ? ' ' + tr('by {by}', { by }) : '')

/** Of what is gone, how much nothing shows a repair of. */
export function leftText({ gone, left = 0, ignored = 0 }: { gone: number; left?: number; ignored?: number }) {
  const parts = []
  if (left) parts.push(many(left, '{x1} no longer reported, but nothing proves a fix, so it does not count as fixed.', '{x1} no longer reported, but nothing proves a fix, so they do not count as fixed.', { x1: left === gone ? (gone === 1 ? tr('It is') : tr('All of them are')) : many(left, '{n} of {gone} is', '{n} of {gone} are', { gone: num(gone) }) }))
  if (ignored) parts.push(many(ignored, 'The scanner was told to leave out {n} CVE.', 'The scanner was told to leave out {n} CVEs.'))
  return parts.join(' ')
}

/** What a person should know before sending a file again as complete. */
export function leavesText(assets: { critical?: number }[]) {
  const n = assets.reduce((all, a) => all + (a.critical ?? 0), 0)
  return n ? ' ' + tr('Up to {x1} can then leave the open ones without a proof: as gone with the new version, not as fixed. With an image, findings of its earlier versions can leave, too.', { x1: n === 1 ? tr('1 critical, known exploited or unrated finding') : tr('{n1} critical, known exploited or unrated findings', { n1: num(n) }) }) : ''
}

/** How many names of entries without a CVE a report keeps. */
const mostNoCve = 20
/** What a report left out because it has no CVE number: how many entries, and what they are called instead. Empty when it left out nothing. */
export function noCveText(skipped = 0, names: string[] = []) {
  if (!skipped) return ''
  const left = skipped === 1 ? tr('1 entry has no CVE number and is left out') : tr('{skipped} entries have no CVE number and are left out', { skipped: num(skipped) })
  if (!names.length) return tr('{left}. What {x2} called is not known: the report gives no name, or it was read before FlawForge kept the names.', { left, x2: skipped === 1 ? tr('it is') : tr('they are') })
  return `${left}. ${names.length >= mostNoCve ? tr('The first {mostNoCve} names', { mostNoCve }) : skipped === 1 ? tr('It is called') : tr('They are called')}: ${names.join(', ')}.`
}
