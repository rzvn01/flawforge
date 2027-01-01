import { many, stop, tr } from '@/lang'
import { countOf, listed } from '@/scanners'
import type { EmptyDecision, Kinds } from '@/types'
import { nameOf, num } from '@/words'

/** The same for a decision for many findings, whose page has the reasons and their numbers. */
export const emptySetText = (findings: number) => tr('{x1} now. Open it to see why', { x1: findings === 1 ? tr('Does not cover its finding') : tr('Covers none of its {findings} findings', { findings: num(findings) }) })

/** Why a decision covers nothing now, in one line. Of a rule, nobody counts the hosts that it could have covered. */
export function emptyText({ gone = 0, replaced = 0, fixed = 0, missing = 0, other = 0, rule, unsure }: EmptyDecision, kinds?: Kinds) {
  const parts = [
    fixed && tr('fixed on {fixed}', { fixed: countOf(fixed, kinds) }),
    missing && tr('no longer found on {missing}, without a recorded fix', { missing: countOf(missing, kinds) }),
    replaced && many(replaced, '{n} image replaced by another version', '{n} images replaced by another version'),
    gone && tr('{gone} no longer in the inventory', { gone: countOf(gone, kinds) }),
    other && tr('on {other} another decision counts, or it got worse than this one allows', { other: countOf(other, kinds) }),
  ].filter((part) => part !== 0)
  const text = rule ? tr('Nothing in its scope has it now') : nameOf(listed(parts)) || tr('It has no hosts')
  return text + (unsure ? stop() + tr('Not sure: not all scanners or reports can be read now') : '')
}
