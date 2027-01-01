// How numbers, days and shares are written, the same on every page.
import { language, locale, many, numberLocale, stop, tr } from '@/lang'
import type { Day, Epss, HostContext, Level, Moment, Rated, TicketRow } from './types'

/** From the least to the worst: the place is the number of a severity in every list of five figures. */
export const levels: readonly Level[] = ['unknown', 'low', 'medium', 'high', 'critical']
/** In the order of every list of nine figures. The first one means that nobody has decided yet. */
export const states = ['needs-review', 'investigating', 'remediation-required', 'risk-accepted', 'not-affected', 'false-positive', 'fixed', 'duplicate', 'no-longer-reported'] as const
/** What people read for a word of the server: "remediation-required" is "Remediation required". */
export const nameOf = (word: string) => tr(word.slice(0, 1).toUpperCase() + word.slice(1).replaceAll('-', ' '))
export const levelName = (severity: number) => nameOf(levels[severity] ?? '')

export const num = (n: number) => n.toLocaleString(numberLocale())
export const plural = (n: number, word: string) => many(n, `{n} ${word}`, `{n} ${word}s`)
export const ordinal = (n: number) => language() !== 'en' ? tr('{n}th', { n }) : n + (n % 100 > 10 && n % 100 < 14 ? 'th' : ['th', 'st', 'nd', 'rd'][n % 10] || 'th')
/** A share of a whole in percent. Rounding never says none or all when some are left; Percent() of the server does the same. */
export function share(part: number, whole: number) {
  if (!whole) return '–'
  const p = (100 * part) / whole // in this order an exact half stays one
  return p > 0 && p < 1 ? '<1%' : p < 100 && p > 99 ? '>99%' : Math.round(p) + '%'
}
export const epssText = (e: Epss | null | undefined) => (e ? (e.score * 100).toFixed(e.score < 0.1 ? 1 : 0) + '%' : '–')
export const daysText = (days: number | null) => (days == null ? '–' : plural(days, 'day'))

export const severityOf = ({ severity }: Pick<Rated, 'severity'>) => levels.indexOf(severity)
export const scoreText = ({ cvss }: Pick<Rated, 'cvss'>) => cvss?.toFixed(1) ?? '—'

// Newer browsers write September as "Sept"; three letters for every month keep date columns in line.
const threeLetters = (text: string) => (language() === 'en' ? text.replace('Sept', 'Sep') : text)
export const shortDate = (d: Day) =>
  threeLetters(new Date(d + 'T00:00:00Z').toLocaleDateString(locale(), { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }))
export const dayAndMonth = (d: Day) => threeLetters(new Date(d).toLocaleDateString(locale(), { day: 'numeric', month: 'short', timeZone: 'UTC' }))
/** The day of a moment where the reader is. */
export const localDay = (at: Moment) => threeLetters(new Date(at).toLocaleDateString(locale(), { day: 'numeric', month: 'short', year: 'numeric' }))
export const moment = (at: Moment) => threeLetters(new Date(at).toLocaleString(locale(), { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }))
/** A sentence of the server has its times in UTC, as its files do; the pages have the time of the reader. */
export const inLocalTime = (text: string) =>
  text.replace(/(\d{1,2} [A-Z][a-z]+ \d{4}), (\d{2}:\d{2}) UTC/g, (whole, day: string, time: string) => {
    const at = new Date(`${day} ${time} UTC`)
    return isNaN(at.getTime()) ? whole : momentWithYear(at.toISOString())
  })
/** The whole of a moment, with the time zone of the reader. */
export const momentWithYear = (at: Moment) =>
  threeLetters(new Date(at).toLocaleString(locale(), { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }))
export const clock = (at: Moment) => new Date(at).toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit' })
/** The time, with the day when it is not today. */
export const lately = (at: Moment) => (new Date(at).toDateString() === new Date().toDateString() ? clock(at) : moment(at))
/** Today plus some days. */
export const dayFromNow = (days: number): Day => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10)

export const windowText = (c: HostContext) => (c.window ? c.window + (c.next ? tr(', next {next}', { next: shortDate(c.next) }) : tr(', passed')) : '')
export const fixText = (f: { exact: boolean; version: string }) => (f.exact ? f.version : tr('after {version}', { version: f.version }))
export const agentNames: Partial<Record<string, string>> = {
  active: tr('Active'),
  disconnected: tr('Disconnected'),
  'never-connected': tr('Never connected'),
  pending: tr('Pending'),
  removed: tr('Removed from Wazuh'),
}
export const sum = (values: number[]) => values.reduce((a, b) => a + b, 0)
export const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e))
type Progress = Pick<TicketRow, 'left' | 'count' | 'proven' | 'state'>
export const ticketProgress = (t: Progress) => (t.state === 'lost' ? '–' : t.left ? tr('{left} of {count}', { left: num(t.left), count: num(t.count) }) : t.proven === 'no' ? tr('None, not proven') : tr('All {count} done', { count: num(t.count) }))
/** What the ticket system says, and whether that fits to what the scanner says: closed is not fixed. Nothing for a system that cannot be read. */
export function ticketState(t: Progress & Pick<TicketRow, 'in' | 'word'>): { text: string; bad?: boolean } {
  const at = t.in ?? tr('the ticket system')
  const still = t.left ? many(t.left, ', still found on {n} host', ', still found on {n} hosts') : ''
  if (t.state === 'closed') return { text: tr('Closed in {at}{still}', { at, still }), bad: t.left > 0 }
  if (t.state === 'gone') return { text: tr('Not in {at} any more{still}', { at, still }), bad: t.left > 0 }
  if (t.state === 'unsure') return { text: tr('Not known yet whether {at} has it', { at }), bad: true }
  if (t.state === 'lost') return { text: tr('Did not arrive in {at}', { at }), bad: true }
  return { text: t.state === 'open' ? (t.word ?? tr('Open')) : '' }
}
export const isPast = (at: Moment) => Date.parse(at) < Date.now()

/** An image without a tag is named by its digest, of which the beginning is enough to tell builds apart. */
export const shortName = (name: string) => name.replace(/(@sha256:[0-9a-f]{12})[0-9a-f]{52}$/, '$1…')

/** Who saved a decision and when, and who approved it. The whole of it: an auditor asks for exactly this. */
export function savedBy(e: { name?: string; actor: string; at: Moment; approval?: { name?: string; actor: string; at: Moment; same?: boolean }; samePerson?: boolean }) {
  const one = (approved: boolean, x: { name?: string; actor: string; at: Moment }) => (approved ? tr('approved by {person}, {at}', { person: personOf(x, true), at: momentWithYear(x.at) }) : tr('saved by {person}, {at}', { person: personOf(x, true), at: momentWithYear(x.at) }))
  return one(false, e) + (e.approval ? `, ${one(true, e.approval)}` : '') + (e.approval?.same ? stop() + tr('Both accounts have the same name or mail address') : e.samePerson ? stop() + tr('This account has your name') : '')
}

/** Who did something: the name and the username. A name can be chosen, and two people can have the same. `whole` has the
 * username with its domain, for administrators only: it can be the mail address of a person. */
export function personOf({ name, actor = '' }: { name?: string; actor?: string }, whole = false) {
  const full = actor.startsWith('local:') ? actor.slice(6) : (usernames[actor] ?? '')
  const user = whole && withDomain ? full : full.replace(/@.*/, '')
  if (!name) return user || actor || tr('Unknown person')
  return user && user.toLowerCase() !== name.toLowerCase() ? `${name} (${user})` : name
}
// The entries have the ID of an account, which nobody knows by heart. The summary says how these people sign in.
let usernames: Record<string, string> = {}
let withDomain = true
export const knowPeople = (people: Record<string, string> = {}, admin = true) => {
  withDomain = admin
  usernames = people
}
/** What the pages say after a ticket was asked for. */
export const ticketMade = (t: Pick<TicketRow, 'number' | 'taken' | 'in'>, places: string) =>
  t.taken ? tr('Ticket {x1} was in {x2} already, so there is no second one. Compare its text: it can name other hosts.', { x1: t.number ?? '', x2: t.in ?? tr('the ticket system') }) : tr('Ticket {x1} created for {places}', { x1: t.number ?? '', places })
