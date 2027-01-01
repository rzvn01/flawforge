// What no update removes, and the reason a scanner gives for it.
import { many, tr } from '@/lang'
import type { Work } from '@/types'
import { num, share, sum } from '@/words'

/** The reasons in the order of the filter: those without hope last. */
export const noFixNames: Record<string, string> = {
  unexplained: tr('No reason given'),
  'not-yet': tr('Not fixed yet'),
  'under-investigation': tr('Under investigation'),
  deferred: tr('Fix deferred'),
  'end-of-support': tr('Out of support'),
  'will-not-fix': tr('Will not be fixed'),
}
const spoken: Record<string, string> = {
  'not-yet': tr('not fixed yet'),
  'under-investigation': tr('under investigation'),
  deferred: tr('put off by the vendor'),
  'end-of-support': tr('out of support'),
  'will-not-fix': tr('that the vendor will not fix'),
}
/** For a "Fixed in" without a version. */
export const noFixText = (reason?: string) => (reason && reason !== 'unexplained' ? (noFixNames[reason] ?? tr('Not known')) : tr('Not known'))

export const reasonsOf = (counts: Partial<Record<string, number>>) => Object.keys(noFixNames).flatMap((id): [string, number][] => (counts[id] ? [[id, counts[id]]] : []))

/** "310 not fixed yet and 12 out of support", or nothing when no scanner says why. Those without a reason are not named. */
export function reasonsText(counts: Partial<Record<string, number>>) {
  const texts = reasonsOf(counts).filter(([id]) => id !== 'unexplained').map(([id, n]) => num(n) + ' ' + (spoken[id] ?? id))
  return texts.length > 1 ? tr('{x1} and {x2}', { x1: texts.slice(0, -1).join(', '), x2: String(texts.at(-1)) }) : (texts[0] ?? '')
}
/** How much of the open work can be done at all. */
export function workText({ open, fixable, noFix }: Work) {
  if (!open) return ''
  const left = sum(reasonsOf(noFix).map(([, n]) => n))
  if (!left) return tr('Updates can remove every open finding.')
  const why = reasonsText(noFix)
  return many(open, 'Updates can remove {fixable} of {n} open finding ({fixable2}). No update removes the other {left}{x4}.', 'Updates can remove {fixable} of {n} open findings ({fixable2}). No update removes the other {left}{x4}.', { fixable: num(fixable), fixable2: share(fixable, open), left: num(left), x4: why && tr(', among them {why}', { why }) })
}
