import { tr } from '@/lang'
import { noFixNames } from '@/noFix'
import type { CveHost, Installed } from '@/types'
import { windowsUpdateText } from '@/windowsUpdate'
import { fixText } from '@/words'

/** The fixed versions across the hosts, the most frequent first, and how many more there are. */
export function fixedIn(hosts: Pick<CveHost, 'id' | 'noFix'>[], installed: Partial<Record<string, Installed[]>> = {}) {
  const fixes = new Map<string, number>()
  for (const h of hosts)
    // Two scanners often say the same about one host.
    for (const text of new Set((installed[h.id] ?? []).flatMap(({ pkg, fix, windowsUpdate }) => (fix ? [pkg + ' ' + fixText(fix) + (windowsUpdate === undefined ? '' : ` (${windowsUpdateText(windowsUpdate)})`)] : [])))) fixes.set(text, (fixes.get(text) ?? 0) + 1)
  const all = [...fixes].sort((a, b) => b[1] - a[1]).map(([text]) => text)
  const most = 3
  // Without any version, the reason says more than nothing: the one that leaves the least hope.
  if (!all.length) return Object.keys(noFixNames).slice(1).reverse().flatMap((id) => (hosts.some((h) => h.noFix === id) ? [noFixNames[id] ?? ''] : []))[0] ?? ''
  return all.slice(0, most).join('; ') + (all.length > most ? ' ' + tr('and {x1} more', { x1: all.length - most }) : '')
}
