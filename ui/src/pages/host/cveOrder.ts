import { language, tr } from '@/lang'
import type { Params } from '@/address'
import { stateName } from '@/decisions'
import { decisionText } from '@/panels/cve/hostColumns'
import type { HostDetail, Installed, Summary } from '@/types'
import { epssText, fixText, levels, nameOf, scoreText, shortDate } from '@/words'

type Cve = HostDetail['cves'][number]
type Packages = Partial<Record<string, Installed[]>>

export const versionOf = (p: Installed) => p.version
export const fixOf = (p: Installed) => p.fixed ?? (p.fix ? fixText(p.fix) : '')
/** The different versions of the packages behind a CVE; the first one stands in the cell. */
export const versionsOf = (found: Installed[] = [], of: (p: Installed) => string) => [...new Set(found.map(of).filter(Boolean))]

const values: Partial<Record<string, (c: Cve, packages: Packages) => string | number | null | undefined>> = {
  id: (c) => c.id,
  pkg: (c) => c.pkg,
  scanner: (c) => c.scanners?.join(', '),
  installed: (c, packages) => versionsOf(packages[c.id], versionOf)[0],
  fixed: (c, packages) => versionsOf(packages[c.id], fixOf)[0],
  // Within one severity by the score, which is 10 at most.
  severity: (c) => levels.indexOf(c.severity) * 11 + (c.cvss ?? 0),
  epss: (c) => c.epss?.score,
  due: (c) => c.due,
  state: (c) => stateName(c.state),
}
const words = new Intl.Collator(language(), { numeric: true })

/** The CVEs in the order of a column. What has no value there comes last in both directions. */
export function inOrder(cves: Cve[], { sort = '', direction }: Params, packages: Packages = {}): Cve[] {
  const value = values[sort]
  // As in Vulnerabilities: what attackers use already comes first, while it is open.
  if (!value) return cves.toSorted((a, b) => Number(b.kev && !!b.due) - Number(a.kev && !!a.due))
  const turn = direction === 'asc' ? 1 : -1
  return cves
    .map((c) => ({ c, x: value(c, packages) ?? '' }))
    .sort((a, b) => {
      if (a.x === '' || b.x === '') return Number(a.x === '') - Number(b.x === '')
      return turn * (typeof a.x === 'number' && typeof b.x === 'number' ? a.x - b.x : words.compare(String(a.x), String(b.x)))
    })
    .map(({ c }) => c)
}

/** What people read in a column, to filter by. */
export function textOf(column: string, c: Cve, data: Summary, packages: Packages = {}): string {
  switch (column) {
    case 'pkg': return c.pkg
    case 'scanner': return c.scanners?.join(', ') ?? ''
    case 'installed': return versionsOf(packages[c.id], versionOf).join(', ')
    case 'fixed': return versionsOf(packages[c.id], fixOf).join(', ')
    case 'severity': return `${scoreText(c)} ${nameOf(c.severity)}`
    case 'epss': return epssText(c.epss)
    case 'due': return c.due ? shortDate(c.due) + (c.overdue ? tr(', past due') : '') : ''
    case 'state': return decisionText(data, c)
    default: return c.id
  }
}
