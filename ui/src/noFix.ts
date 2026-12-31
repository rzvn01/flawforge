// What no update removes, and the reason a scanner gives for it.
import type { Work } from '@/types'
import { num, plural, share, sum } from '@/words'

/** The reasons in the order of the filter: those without hope last. */
export const noFixNames: Record<string, string> = {
  unexplained: 'No reason given',
  'not-yet': 'Not fixed yet',
  'under-investigation': 'Under investigation',
  deferred: 'Fix deferred',
  'end-of-support': 'Out of support',
  'will-not-fix': 'Will not be fixed',
}
const spoken: Record<string, string> = {
  'not-yet': 'not fixed yet',
  'under-investigation': 'under investigation',
  deferred: 'put off by the vendor',
  'end-of-support': 'out of support',
  'will-not-fix': 'that the vendor will not fix',
}
/** For a "Fixed in" without a version. */
export const noFixText = (reason?: string) => (reason && reason !== 'unexplained' ? (noFixNames[reason] ?? 'Not known') : 'Not known')

export const reasonsOf = (counts: Partial<Record<string, number>>) => Object.keys(noFixNames).flatMap((id): [string, number][] => (counts[id] ? [[id, counts[id]]] : []))

/** "310 not fixed yet and 12 out of support", or nothing when no scanner says why. Those without a reason are not named. */
export function reasonsText(counts: Partial<Record<string, number>>) {
  const texts = reasonsOf(counts).filter(([id]) => id !== 'unexplained').map(([id, n]) => num(n) + ' ' + (spoken[id] ?? id))
  return texts.length > 1 ? texts.slice(0, -1).join(', ') + ' and ' + String(texts.at(-1)) : (texts[0] ?? '')
}
/** How much of the open work can be done at all. */
export function workText({ open, fixable, noFix }: Work) {
  if (!open) return ''
  const left = sum(reasonsOf(noFix).map(([, n]) => n))
  if (!left) return `Updates can remove every open finding.`
  const why = reasonsText(noFix)
  return `Updates can remove ${num(fixable)} of ${plural(open, 'open finding')} (${share(fixable, open)}). No update removes the other ${num(left)}${why && ', among them ' + why}.`
}
