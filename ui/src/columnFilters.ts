// The filters in the headings of a list that the server keeps: they are in the address, so Back, a link, a saved view and
// the files have them too.
import type { PageName, Params } from './address'
import type { ColumnFilter, ColumnFilters } from './parts/ui/order'

/** Where the server says what is in the columns of the list of a page. */
export const columnsOf: Partial<Record<PageName, [list: string, own?: Record<string, string>]>> = {
  Vulnerabilities: ['vulnerabilities'], Hosts: ['hosts'], Packages: ['packages'], Configuration: ['checks'], OtherResults: ['other-results'], Tickets: ['tickets'], Reported: ['assets'], Fixes: ['remediation'],
  Exceptions: ['decisions'], Rules: ['decisions', { list: 'rules' }], Expiring: ['decisions', { list: 'expiring' }], Approvals: ['decisions', { list: 'approvals' }], Mine: ['decisions', { list: 'my-teams' }],
}

/** Those that are not called like their name in the address. */
export const columnNames: Partial<Record<string, string>> = {
  id: 'CVE ID', cve: 'CVE', pkg: 'Package', score: 'CVSS', epss: 'EPSS', kev: 'KEV', cves: 'CVEs', os: 'Operating system', team: 'Team', seen: 'Last seen', total: 'CVEs', pending: 'Awaiting review', overdue: 'Past due',
  unreported: 'No longer reported', restart: 'Open until restart', check: 'Should be', policy: 'Checklist', failing: 'Hosts to correct', compliance: 'Rule', saved: 'Saved by', left: 'Hosts left', joined: 'Joined with', scanned: 'Last report', version: 'Install at least', kind: 'Change', days: 'Time to fix',
}

const isTexts = (x: unknown): x is string[] | undefined => x === undefined || (Array.isArray(x) && x.every((one) => typeof one === 'string'))
function readFilter(x: unknown): ColumnFilter | undefined {
  if (!x || typeof x !== 'object') return
  const { text = '', only, not, ...others } = x as Record<string, unknown>
  if (typeof text !== 'string' || !isTexts(only) || !isTexts(not) || Object.keys(others).length) return
  return { text, ...(only && { only }), ...(not && { not }) }
}
/** An address can say anything, so what is no filter of these columns is left out. */
export function readColumns({ columns }: Params, names?: string[]): ColumnFilters<string> {
  if (!columns) return {}
  try {
    const all: unknown = JSON.parse(columns)
    if (!all || typeof all !== 'object' || Array.isArray(all)) return {}
    return Object.fromEntries(Object.entries(all).flatMap(([name, one]) => {
      const filter = !names || names.includes(name) ? readFilter(one) : undefined
      return filter ? [[name, filter]] : []
    }))
  } catch {
    return {}
  }
}
/** Nothing when no column has a filter. */
export function writeColumns(filters: ColumnFilters<string>) {
  const set = Object.entries(filters).flatMap(([name, f]) => (f && (f.text || f.only || f.not?.length) ? [[name, { ...(f.text && { text: f.text }), ...(f.only && { only: f.only }), ...(f.not?.length && { not: f.not }) }]] : []))
  return set.length ? JSON.stringify(Object.fromEntries(set)) : undefined
}
