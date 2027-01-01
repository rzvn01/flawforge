// The address of a page: a path in small letters and its filters behind the question mark, so bookmarks, Back and shared
// links work. internal/server/addresses.go has the same list of pages.
import { tr } from '@/lang'
import { readColumns, writeColumns } from './columnFilters'
import filters from './filters.json'
import type { CvePanel } from './panels'
import type { ListKind } from './types'
import { levels, states } from './words'

const paths = {
  Overview: '/overview',
  Vulnerabilities: '/vulnerabilities',
  Packages: '/packages',
  Hosts: '/hosts',
  /** With the ID of the host behind it. */
  Host: '/hosts',
  Configuration: '/configuration',
  OtherResults: '/other-results',
  Scanners: '/scanners',
  Reported: '/scanners/reports',
  HandIn: '/scanners/hand-in',
  /** All updates in one order. The menu has the pages below; links to one update lead here. */
  Plan: '/plan',
  Systems: '/updates/systems',
  EndOfLife: '/updates/end-of-life',
  NoFix: '/updates/no-fix',
  Maintenance: '/updates/maintenance',
  Exceptions: '/decisions',
  Rules: '/decisions/rules',
  Expiring: '/decisions/expiring',
  Approvals: '/decisions/approvals',
  Mine: '/decisions/my-teams',
  /** Decisions for many findings, one of them with its ID behind it. */
  Many: '/decisions/many',
  /** Requests for an exception, of people who can only read. */
  Requests: '/decisions/requests',
  Tickets: '/tickets',
  Dashboard: '/reports',
  Summary: '/reports/summary',
  Evidence: '/reports/evidence',
  Fixes: '/reports/fixes',
  Teams: '/teams',
  Settings: '/settings',
  Profile: '/profile',
  Appearance: '/profile/appearance',
  Password: '/profile/password',
  About: '/about',
} as const
export type PageName = keyof typeof paths
export type Params = Partial<Record<string, string>>
export interface Address {
  page: PageName
  params: Params
  /** Which page of a list, counted from 1. */
  number: number
  /** The part of the page that is open where the layout makes tabs of them. */
  part?: string
}
const isPage = (name: string): name is PageName => name in paths
/** The pages by their path. */
const byPath = new Map(Object.entries(paths).flatMap(([name, path]) => (name === 'Host' || !isPage(name) ? [] : [[path as string, name] as const])))
/** The tabs of the settings, each a path of its own. The first one has none. */
export const settingsTabs = ['general', 'teams', 'host-facts', 'notifications', 'ticket-systems', 'appearance', 'access', 'history'] as const

/**
 * An ID as one part of a path. Those of images have slashes, and many proxies refuse an encoded slash, so that is written
 * like in a JSON pointer: ~1, and ~0 for the ~ itself.
 */
export const segment = (id: string) => encodeURIComponent(id.replaceAll('~', '~0').replaceAll('/', '~1')).replaceAll('%3A', ':').replaceAll('%40', '@')
function idIn(text: string) {
  try {
    return decodeURIComponent(text).replaceAll('~1', '/').replaceAll('~0', '~')
  } catch {
    return text
  }
}

/** What stands behind the question mark. The commas of a list stay as they are, which is easier to read. */
const queryOf = (params: Params) => new URLSearchParams(Object.entries(params).flatMap(([k, v]) => (v ? [[k, v]] : []))).toString().replaceAll('%2C', ',')
const withQuery = (path: string, params: Params) => [path, queryOf(params)].filter(Boolean).join('?')
const paramsOf = (query = '') => Object.fromEntries(new URLSearchParams(query)) as Params

/** What each list can be narrowed by. The server would refuse anything else, such as a filter that is not there any more. */
const lists: Partial<Record<string, Partial<Record<string, string[]>>>> = filters
/** On the page of a host. */
const both = { state: [...states, 'open', 'in-progress'], severity: levels as readonly string[] }
/** These say more about the page itself. */
const more = ['page', 'cve', 'level', 'hosts', 'part', 'check']
function onlyKnown(path: string, params: Params): Params {
  const list = lists[path.startsWith(paths.Vulnerabilities + '/') ? paths.Vulnerabilities : path]
  return Object.fromEntries(
    Object.entries(params).flatMap(([name, value = '']) => {
      const words = list ? list[name] : name === 'state' || name === 'severity' ? both[name] : []
      if (words?.[0] === 'columns') {
        const kept = writeColumns(readColumns({ columns: value }, words.slice(1)))
        return kept ? [[name, kept]] : []
      }
      if (more.includes(name) || words?.length === 0) return [[name, value]]
      if (words?.[0] === 'number') return /^\d{1,3}$/.test(value) ? [[name, value]] : []
      // The API says true where the pages say yes.
      const asked = words?.[0] === 'yes' && value === 'true' ? 'yes' : value
      const kept = asked.split(',').filter((word) => words?.includes(word)).join()
      return kept ? [[name, kept]] : []
    }),
  )
}
/** The same address without filters that are not known. */
export function tidy(address: string) {
  const [path = '', query] = address.split('?')
  const asked = paramsOf(query), kept = onlyKnown(path, asked)
  return Object.entries(asked).every(([name, value]) => kept[name] === value) ? address : withQuery(path, kept)
}

/** What a list is not filtered by: its page, and the CVE that is open over it. */
const notFilters = ['page', 'cve', 'level', 'hosts', 'part']
/** Reads a path with its query. An address that is no page is the overview; the server says "not found" before that. */
export function readAddress(text: string): Address {
  const [path = '', query] = text.split('?')
  const { page: number = '', part, ...others } = paramsOf(query)
  const params = onlyKnown(path, Object.fromEntries(Object.entries(others).filter(([key]) => !notFilters.includes(key))))
  const at = (page: PageName, more: Params = {}): Address => ({ page, params: { ...params, ...more }, number: Math.max(1, parseInt(number) || 1), ...(part && { part }) })
  const page = byPath.get(path)
  if (page) return at(page)
  const [, list, id = ''] = path.split('/')
  if (list === 'vulnerabilities') return at('Vulnerabilities')
  if (list === 'hosts' && id) return at('Host', { id: idIn(id) })
  if (list === 'teams' && id) return at('Teams', { id: idIn(id) })
  if (path.startsWith(paths.Many + '/')) return at('Many', { id: idIn(path.slice(paths.Many.length + 1)) })
  if (list === 'settings') return at('Settings', { tab: id })
  return at('Overview')
}
/** The address of a page with its filters. A host or a team is a part of the path, and so is a tab of the settings. */
export function linkTo(page: PageName, params: Params = {}) {
  const { id, tab, ...filters } = params
  const own = page === 'Host' || page === 'Teams' || page === 'Many' ? id && segment(id) : page === 'Settings' && tab !== settingsTabs[0] ? tab : undefined
  return withQuery(own ? paths[page] + '/' + own : paths[page], own || !id ? filters : { ...filters, id })
}
/** Over the list of vulnerabilities, the open CVE is the last part of the path; over any other page it is a parameter. */
export function writeAddress({ page, params, number, part }: Address, cve?: CvePanel | null) {
  const more = { ...params, ...(number > 1 && { page: String(number) }), part }
  if (!cve) return linkTo(page, more)
  const panel = { level: cve.severity == null ? undefined : levels[cve.severity], hosts: cve.all ? 'all' : undefined }
  return page === 'Vulnerabilities' ? withQuery(paths[page] + '/' + segment(cve.id), { ...more, ...panel }) : linkTo(page, { ...more, cve: cve.id, ...panel })
}
/** The address of a CVE, for links: the list lies behind it. */
export const linkToCve = (id: string, severity: number | null = null) => writeAddress({ page: 'Vulnerabilities', params: {}, number: 1 }, { id, severity, all: false })
/** The CVE that is open over the page. */
export function readCve(text: string): CvePanel | null {
  const [path = '', query] = text.split('?')
  const { cve, level = '', hosts } = paramsOf(query)
  const [, list, own] = path.split('/')
  const id = list === 'vulnerabilities' && own ? idIn(own) : cve
  const severity = (levels as readonly string[]).indexOf(level)
  return id ? { id, severity: severity < 0 ? null : severity, all: hosts === 'all' } : null
}
export const isOurs = (path: string) => path === '/' || byPath.has(path) || /^\/(vulnerabilities|hosts|teams|decisions\/many)\/[^/]+$/.test(path) || settingsTabs.some((tab) => path === paths.Settings + '/' + tab)

/** The pages that are one list, and the name of that list. */
export const listKinds: Partial<Record<PageName, ListKind>> = {
  Vulnerabilities: 'vulnerabilities', Hosts: 'hosts', Packages: 'packages', Configuration: 'checks', OtherResults: 'other-results', Tickets: 'tickets',
  Mine: 'my-teams', Exceptions: 'active', Rules: 'rules', Expiring: 'expiring', Approvals: 'approvals',
}
/** The decision lists are tabs of one page; each keeps its own address. */
export const isDecisionPage = (page: PageName) => ['Exceptions', 'Rules', 'Expiring', 'Approvals', 'Mine', 'Many', 'Requests'].includes(page)

const labels: Partial<Record<PageName, string>> = {
  Configuration: tr('Insecure settings'), OtherResults: tr('Other results'), Plan: tr('All updates'), Systems: tr('Operating systems'), EndOfLife: tr('End of life'), NoFix: tr('No fix available'), Dashboard: tr('Reports'), Summary: tr('Reports: summary'), Fixes: tr('Reports: fixes'), Evidence: tr('Reports: evidence'), Host: 'Hosts', Exceptions: tr('Decisions'), Rules: tr('Decisions: rules'), Expiring: tr('Decisions: expiring'),
  HandIn: tr('Upload a report'), Reported: tr('Scanners: reports'), Approvals: tr('Decisions: approvals'), Mine: tr('Decisions: my teams'), Many: tr('Decisions: for many findings'), Requests: tr('Decisions: requests'), Password: tr('Change password'), Profile: tr('Your profile'),
}
export const label = (page: PageName) => labels[page] ?? tr(page)
