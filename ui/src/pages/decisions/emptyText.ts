import { countOf, listed } from '@/scanners'
import type { EmptyDecision, Kinds } from '@/types'
import { nameOf, num, plural } from '@/words'

/** The same for a decision for many findings, whose page has the reasons and their numbers. */
export const emptySetText = (findings: number) => `${findings === 1 ? 'Does not cover its finding' : `Covers none of its ${num(findings)} findings`} now. Open it to see why`

/** Why a decision covers nothing now, in one line. Of a rule, nobody counts the hosts that it could have covered. */
export function emptyText({ gone = 0, replaced = 0, fixed = 0, missing = 0, other = 0, rule, unsure }: EmptyDecision, kinds?: Kinds) {
  const parts = [
    fixed && `fixed on ${countOf(fixed, kinds)}`,
    missing && `no longer found on ${countOf(missing, kinds)}, without a recorded fix`,
    replaced && `${plural(replaced, 'image')} replaced by another version`,
    gone && `${countOf(gone, kinds)} no longer in the inventory`,
    other && `on ${countOf(other, kinds)} another decision counts, or it got worse than this one allows`,
  ].filter((part) => part !== 0)
  const text = rule ? 'Nothing in its scope has it now' : nameOf(listed(parts)) || 'It has no hosts'
  return text + (unsure ? '. Not sure: not all scanners or reports can be read now' : '')
}
