// What the columns of the hosts in the CVE panel say, so that their order and filters count for all hosts and not only
// for those of the page on screen.
import { tr } from '@/lang'
import { isUndecided, stateName } from '@/decisions'
import { lostSince } from '@/parts/DecisionCell'
import { compareTexts, type ColumnFilters, type Order } from '@/parts/ui/order'
import type { CveHost, HostDecision, Installed, Summary } from '@/types'
import { nameOf, scoreText, severityOf, shortDate } from '@/words'

export type HostColumn = 'name' | 'severity' | 'installed' | 'scanner' | 'seen' | 'due' | 'decision'
export interface HostOrder extends Pick<Order, 'down'> {
  column: HostColumn
}
export type HostFilters = ColumnFilters<HostColumn>
export type InstalledOn = Partial<Record<string, Installed[]>>

export const versionsOf = (found: Installed[] = []) => [...new Set(found.map((p) => p.version).filter(Boolean))]

/** The decision as its column says it. */
export function decisionText(data: Summary, h: HostDecision) {
  const undecided = isUndecided(data, h.state)
  const word = h.unconfirmed ? tr('Fix not confirmed') : undecided && h.waiting ? tr('Awaiting approval') : undecided && h.lost ? lostSince(h.lost) : stateName(h.state)
  return h.owner ? `${word}, ${h.owner}` : word
}

/** What people read in the column, to filter by. */
export function textOf(column: HostColumn, h: CveHost, data: Summary, installed?: InstalledOn): string {
  switch (column) {
    case 'name': return h.name
    case 'severity': return `${scoreText(h)} ${nameOf(h.severity)}${h.rated ? tr(', custom rating: {rated}', { rated: nameOf(h.rated) }) : ''}`
    case 'installed': return versionsOf(installed?.[h.id]).join(', ')
    case 'scanner': return (h.scanners ?? []).join(', ')
    case 'seen': return h.seen ? shortDate(h.seen) : ''
    case 'due': return h.due ? shortDate(h.due) + (h.overdue ? tr(', past due') : '') : ''
    case 'decision': return decisionText(data, h)
  }
}
/** What the column is sorted by: the severity before the score. */
const worthOf: typeof textOf = (column, h, data, installed) => (column === 'severity' ? (severityOf(h) * 100 + (h.cvss ?? 0)).toFixed(1) : textOf(column, h, data, installed))

export function sortHosts(hosts: CveHost[], { column, down }: HostOrder, data: Summary, installed?: InstalledOn) {
  const rows = hosts.map((h) => ({ h, worth: worthOf(column, h, data, installed) }))
  return rows.sort((a, b) => compareTexts(a.worth, b.worth, down)).map(({ h }) => h)
}
