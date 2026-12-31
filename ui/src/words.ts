// How numbers, days and shares are written, the same on every page.
import type { Day, Epss, HostContext, Level, Moment, Rated, TicketRow } from './types'

/** From the least to the worst: the place is the number of a severity in every list of five figures. */
export const levels: readonly Level[] = ['unknown', 'low', 'medium', 'high', 'critical']
/** In the order of every list of nine figures. The first one means that nobody has decided yet. */
export const states = ['needs-review', 'investigating', 'remediation-required', 'risk-accepted', 'not-affected', 'false-positive', 'fixed', 'duplicate', 'no-longer-reported'] as const
/** What people read for a word of the server: "remediation-required" is "Remediation required". */
export const nameOf = (word: string) => word.slice(0, 1).toUpperCase() + word.slice(1).replaceAll('-', ' ')
export const levelName = (severity: number) => nameOf(levels[severity] ?? '')

export const num = (n: number) => n.toLocaleString('en-US')
export const plural = (n: number, word: string) => num(n) + ' ' + word + (n === 1 ? '' : 's')
export const ordinal = (n: number) => n + (n % 100 > 10 && n % 100 < 14 ? 'th' : ['th', 'st', 'nd', 'rd'][n % 10] || 'th')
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
const threeLetters = (text: string) => text.replace('Sept', 'Sep')
export const shortDate = (d: Day) =>
  threeLetters(new Date(d + 'T00:00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }))
export const dayAndMonth = (d: Day) => threeLetters(new Date(d).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' }))
/** The day of a moment where the reader is. */
export const localDay = (at: Moment) => threeLetters(new Date(at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }))
export const moment = (at: Moment) => threeLetters(new Date(at).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }))
/** A sentence of the server has its times in UTC, as its files do; the pages have the time of the reader. */
export const inLocalTime = (text: string) =>
  text.replace(/(\d{1,2} [A-Z][a-z]+ \d{4}), (\d{2}:\d{2}) UTC/g, (whole, day: string, time: string) => {
    const at = new Date(`${day} ${time} UTC`)
    return isNaN(at.getTime()) ? whole : momentWithYear(at.toISOString())
  })
/** The whole of a moment, with the time zone of the reader. */
export const momentWithYear = (at: Moment) =>
  threeLetters(new Date(at).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }))
export const clock = (at: Moment) => new Date(at).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
/** The time, with the day when it is not today. */
export const lately = (at: Moment) => (new Date(at).toDateString() === new Date().toDateString() ? clock(at) : moment(at))
/** Today plus some days. */
export const dayFromNow = (days: number): Day => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10)

export const windowText = (c: HostContext) => (c.window ? c.window + (c.next ? ', next ' + shortDate(c.next) : ', passed') : '')
export const fixText = (f: { exact: boolean; version: string }) => (f.exact ? '' : 'after ') + f.version
export const agentNames: Partial<Record<string, string>> = {
  active: 'Active',
  disconnected: 'Disconnected',
  'never-connected': 'Never connected',
  pending: 'Pending',
  removed: 'Removed from Wazuh',
}
export const sum = (values: number[]) => values.reduce((a, b) => a + b, 0)
export const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e))
type Progress = Pick<TicketRow, 'left' | 'count' | 'proven' | 'state'>
export const ticketProgress = (t: Progress) => (t.state === 'lost' ? '–' : t.left ? num(t.left) + ' of ' + num(t.count) : t.proven === 'no' ? 'None, not proven' : 'All ' + num(t.count) + ' done')
/** What the ticket system says, and whether that fits to what the scanner says: closed is not fixed. Nothing for a system that cannot be read. */
export function ticketState(t: Progress & Pick<TicketRow, 'in' | 'word'>): { text: string; bad?: boolean } {
  const at = t.in ?? 'the ticket system'
  const still = t.left ? `, still found on ${plural(t.left, 'host')}` : ''
  if (t.state === 'closed') return { text: `Closed in ${at}${still}`, bad: t.left > 0 }
  if (t.state === 'gone') return { text: `Not in ${at} any more${still}`, bad: t.left > 0 }
  if (t.state === 'unsure') return { text: `Not known yet whether ${at} has it`, bad: true }
  if (t.state === 'lost') return { text: `Did not arrive in ${at}`, bad: true }
  return { text: t.state === 'open' ? (t.word ?? 'Open') : '' }
}
export const isPast = (at: Moment) => Date.parse(at) < Date.now()

/** An image without a tag is named by its digest, of which the beginning is enough to tell builds apart. */
export const shortName = (name: string) => name.replace(/(@sha256:[0-9a-f]{12})[0-9a-f]{52}$/, '$1…')

/** Who saved a decision and when, and who approved it. The whole of it: an auditor asks for exactly this. */
export function savedBy(e: { name?: string; actor: string; at: Moment; approval?: { name?: string; actor: string; at: Moment; same?: boolean }; samePerson?: boolean }) {
  const one = (what: string, x: { name?: string; actor: string; at: Moment }) => `${what} by ${personOf(x, true)}, ${momentWithYear(x.at)}`
  return one('saved', e) + (e.approval ? `, ${one('approved', e.approval)}` : '') + (e.approval?.same ? '. Both accounts have the same name or mail address' : e.samePerson ? '. This account has your name' : '')
}

/** Who did something: the name and the username. A name can be chosen, and two people can have the same. `whole` has the
 * username with its domain, for administrators only: it can be the mail address of a person. */
export function personOf({ name, actor = '' }: { name?: string; actor?: string }, whole = false) {
  const full = actor.startsWith('local:') ? actor.slice(6) : (usernames[actor] ?? '')
  const user = whole && withDomain ? full : full.replace(/@.*/, '')
  if (!name) return user || actor || 'Unknown person'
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
  t.taken ? `Ticket ${t.number ?? ''} was in ${t.in ?? 'the ticket system'} already, so there is no second one. Compare its text: it can name other hosts.` : `Ticket ${t.number ?? ''} created for ${places}`
