import { many, tr } from '@/lang'
import { countOf, manyOf } from '@/scanners'
import type { Decision, Kinds } from '@/types'
import { num } from '@/words'

/** A decision for everything holds for images and apps too, once there are some. */
export const everything = (kinds?: Kinds) => tr('All {kinds}', { kinds: manyOf(kinds) })

type Scoped = Pick<Decision, 'value' | 'label' | 'hostNames' | 'count' | 'inScope' | 'holds' | 'unreviewed' | 'future'>

/** "24 of 43 hosts" when a decision does not hold for all of its scope, or nothing. One that waits is counted as if it were in force. */
const partText = ({ inScope = 0, holds = 0 }: Scoped, kinds?: Kinds) => (holds < inScope ? tr('{holds} of {inScope}', { holds: num(holds), inScope: countOf(inScope, kinds) }) : '')
export const openText = ({ unreviewed: n = 0 }: Scoped) => (n ? many(n, '{n} awaits review', '{n} await review') : '')

/** Where a decision applies: all hosts, the first of the chosen hosts and how many more, or the name of the scope. */
export function scopeText(e: Scoped, kinds?: Kinds) {
  const { value, label, hostNames, count, inScope, future } = e
  const part = partText(e, kinds)
  // What is over says how many it was saved for: nobody can tell any more whether these were all.
  if (value === '*') return part || (inScope == null && !future && count != null ? countOf(count, kinds) : everything(kinds))
  if (part) return `${label || value}, ${part}`
  const [first, ...others] = hostNames ?? []
  if (first) return first + (others.length ? ' +' + num((count || others.length + 1) - 1) : '')
  return label || value || ''
}
