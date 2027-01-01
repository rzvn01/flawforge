// Who finds what: Wazuh and other scanners, whose reports FlawForge reads by itself or takes as files.
import { language, many, tr, capital } from '@/lang'
import type { Params } from './address'
import type { AssetKind, Kinds, Summary } from './types'
import { plural } from './words'

type Known = Pick<Summary, 'wazuh' | 'scanners'>
export const wazuh = 'Wazuh'
/** The scanners that this installation has, also Wazuh before its first read. */
const all = ({ wazuh: read, scanners }: Known) => [...(read ? [wazuh] : []), ...scanners.filter((name) => name !== wazuh)]
/** With one scanner only, who found something says nothing: no column, filter or text names it then. */
export const hasSeveral = (data: Known) => all(data).length > 1
export const onlyOne = (data: Known) => all(data).length === 1
export const onlyWazuh = (data: Known) => data.wazuh && !hasSeveral(data)
/** The only scanner by its name, or else "a scanner". */
export const aScanner = (data: Known) => (all(data).length === 1 ? (all(data)[0] ?? '') : tr('a scanner'))
export const theScanners = (data: Known) => (all(data).length === 1 ? (all(data)[0] ?? '') : tr('the scanners'))
/** Nothing is connected and nobody has handed in a report: there is nothing to show on any page. */
export const isEmpty = (data: Known & Pick<Summary, 'hosts'>) => !data.wazuh && !data.hosts

/** Two names, or the first one and how many more. The full list belongs in the title. */
export const shortNames = (names: string[]) => (names.length > 2 ? `${names[0] ?? ''} +${names.length - 1}` : names.join(', '))
/** "Wazuh", "Wazuh and Trivy", "Wazuh, Trivy and Grype" */
export const listed = (names: string[]) => join(names, 'conjunction')

export const kindNames: Record<AssetKind, [one: string, many: string]> = { host: [tr('Host'), tr('Hosts')], image: [tr('Image'), tr('Images')], app: [tr('App'), tr('Apps')] }
const kindOrder: AssetKind[] = ['host', 'image', 'app']
export const kindsOf = (kinds: Kinds = {}) => kindOrder.filter((kind) => kinds[kind])
/** "60 hosts and 3 images" */
export const kindsText = (kinds: Kinds = {}) => listed(kindsOf(kinds).map((kind) => plural(kinds[kind] ?? 0, kind)))
/** The same, also when there are none. */
export const placesText = (kinds: Kinds = {}) => kindsText(kinds) || plural(0, 'host')
export const orderedOr = (names: string[]) => join(names, 'disjunction')
/** The kinds as words, "host" when there are none. */
const wordsFor = (kinds?: Kinds): string[] => (kindsOf(kinds).length ? kindsOf(kinds) : ['host'])
const join = (names: string[], type: 'conjunction' | 'disjunction') =>
  language() === 'en' ? (names.length > 1 ? names.slice(0, -1).join(', ') + (type === 'conjunction' ? ' and ' : ' or ') : '') + (names.at(-1) ?? '') : new Intl.ListFormat(language(), { type }).format(names)
/** What something can be: "host", or "host or image" where there are both. More words come behind them. */
export const oneOf = (kinds?: Kinds, ...more: string[]) => orderedOr([...wordsFor(kinds).map((kind) => tr(kind)), ...more])
export const aOneOf = (kinds?: Kinds, ...more: string[]) => orderedOr([...wordsFor(kinds).map((kind, i) => (i ? tr(kind) : tr(kind === 'host' ? 'a host' : kind === 'image' ? 'an image' : 'an app'))), ...more])
/** The same for many: "hosts and images". */
export const manyOf = (kinds?: Kinds) => listed(wordsFor(kinds).map((kind) => tr(kind + 's')))
/** The name of the page that lists them all. */
export const listName = (kinds?: Kinds) => capital(manyOf(kinds))
/** A number of them when only the sum is known: "1 host or image", "240 hosts and images". Each is a text of its own, because
 * in many languages the number decides the form of every word behind it. */
export function countOf(n: number, kinds?: Kinds) {
  const words = wordsFor(kinds)
  if (words.length === 1) return plural(n, words[0] ?? '')
  if (words.length === 3) return many(n, '{n} host, image or app', '{n} hosts, images and apps')
  if (!words.includes('app')) return many(n, '{n} host or image', '{n} hosts and images')
  return words.includes('host') ? many(n, '{n} host or app', '{n} hosts and apps') : many(n, '{n} image or app', '{n} images and apps')
}
/** The same of one severity: "12 hosts rated Critical". */
export const countOfLevel = (n: number, kinds: Kinds | undefined, level: string) => tr('{hosts} rated {level}', { hosts: countOf(n, kinds), level })
/** The head of a column that counts them, or that names each of them. */
export const headOf = (kinds?: Kinds) => capital(wordsFor(kinds).map((kind) => tr(kind + 's')).join(', '))
export const headOfOne = (kinds?: Kinds) => capital(wordsFor(kinds).map((kind) => tr(kind)).join(', '))
/** "Install at least", or for what is built and not updated: "Build with at least". */
export const updateHead = (kinds?: Kinds) => (wordsFor(kinds).includes('host') ? tr('Install at least') : tr('Build with at least'))
/** What a list can hold: the kind it is narrowed to, or all that there are. */
export const kindsIn = ({ kinds }: Pick<Summary, 'kinds'>, { kind }: Params): Kinds => (kindsOf({ [kind ?? '']: 1 }).length ? { [kind ?? '']: 1 } : kinds)
/** Only the ID is left of what is gone; that of an image or an app begins with the kind. */
export const kindOfId = (id: string): AssetKind => (/^(image|app):/.exec(id)?.[1] as AssetKind | undefined) ?? 'host'
export function countKinds(rows: { kind?: AssetKind }[]) {
  const kinds: Kinds = {}
  for (const { kind = 'host' } of rows) kinds[kind] = (kinds[kind] ?? 0) + 1
  return kinds
}

// Some texts of the server end with advice for a script. The page has a button or a field for the same instead.
const scriptAdvice = / ?(Add \?name= to the address to give it a name|Add \?name= to say which image it is, or \?complete=yes|Add \?name= to say what it is(, or \?complete=yes)?|Upload all of them, or add \?complete=yes if they are really gone)\.?/g
export const withoutAdvice = (text: string) => text.replace(scriptAdvice, '').trim()
export const asksForName = (text = '') => text.includes('?name=')
/** Findings are missing in a way that looks like a filter; the person can say that they are really gone. */
export const asksIfComplete = (text = '') => text.includes('?complete=yes') && !asksForName(text)

/** When something that is gone counts as fixed. */
export function whenFixed(data: Known, hours: number) {
  if (!data.wazuh) return tr('A fix counts with the next complete report that proves a fix.')
  const wait = many(hours, 'once {x1} has not reported the finding for {n} hour and its package is there in a fixed version', 'once {x1} has not reported the finding for {n} hours and its package is there in a fixed version', { x1: onlyWazuh(data) ? 'Wazuh' : tr('it') })
  return onlyWazuh(data) ? tr('A fix counts {wait}.', { wait }) : tr('A fix in Wazuh counts {wait}, in other scanners with the next complete report that proves a fix.', { wait })
}
