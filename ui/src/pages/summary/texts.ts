import type { Day } from '@/types'
import { countOf, kindsOf, listed, placesText } from '@/scanners'
import type { Kinds } from '@/types'
import { dayAndMonth, levelName, num, plural, shortDate, share, sum } from '@/words'
import type { Compared, Report } from './types'

const onlyHosts = (kinds: Kinds) => kindsOf(kinds).every((kind) => kind === 'host')

/** How a figure changed, in words under it. */
export function changeText({ then, now, thenDay }: Compared) {
  if (now == null) return 'not recorded'
  if (then == null || !thenDay) return 'nothing earlier to compare with'
  const by = now - then
  const part = then ? ` (${share(Math.abs(by), then)})` : ''
  return `${by ? `${num(Math.abs(by))} ${by > 0 ? 'more' : 'fewer'}${part} than` : 'the same as'} on ${dayAndMonth(thenDay)}: ${num(then)}`
}
/** Critical findings count with and without a decision, unlike the open ones beside them. */
export function criticalText({ critical, criticalOpen }: Pick<Report, 'critical' | 'criticalOpen'>) {
  const closed = (critical.now ?? 0) - (criticalOpen ?? 0)
  return changeText(critical) + (criticalOpen != null && closed > 0 ? `. ${criticalOpen ? num(criticalOpen) : 'None'} of them ${criticalOpen === 1 ? 'is' : 'are'} open, ${num(closed)} closed by a decision` : '')
}
/** "Open findings, 1,287 fewer" */
export function movedText({ then, now }: Compared) {
  const by = (now ?? 0) - (then ?? 0)
  return 'Open findings, ' + (by ? `${num(Math.abs(by))} ${by > 0 ? 'more' : 'fewer'}` : 'the same number')
}
/** What is accepted today, by severity. */
export function acceptedText({ findings, levels, exploited }: Report['accepted']) {
  if (!findings) return ''
  const by = [4, 3, 2, 1, 0].flatMap((i) => (levels[i] ? [`${num(levels[i])} ${levelName(i).toLowerCase()}`] : []))
  return `The risk of ${plural(findings, 'finding')} is accepted today: ${by.join(', ')}. ${exploited ? num(exploited) : 'None'} of them ${exploited === 1 ? 'is' : 'are'} known exploited.`
}
/** Nothing past due is good news only when something is open at all. */
export function onTimeText(open: number, { findings, others }: Report['accepted']) {
  if (open || !(findings + others)) return open ? 'Every open finding is within its deadline.' : 'No finding is open.'
  return `Nothing is open, because decisions close what was found: ${plural(findings, 'finding')} accepted${others ? `, ${num(others)} closed in another way` : ''}.`
}
/** A change with its sign. */
export const signed = (n: number) => (n > 0 ? '+' : n < 0 ? '−' : '') + num(Math.abs(n))

/** The CVEs behind a package: "CVE-1 and 18 more". */
export const cveText = ({ top, cves }: { top: string; cves: number }) => top + (cves > 1 ? ` and ${num(cves - 1)} more` : '')
export const nameText = (names: string[], count: number) => names.join(', ') + (count > names.length ? ` and ${num(count - names.length)} more` : '')

const monthName = (at: Date) => at.toLocaleDateString('en-GB', { month: 'long', year: 'numeric', timeZone: 'UTC' })
/** The periods to choose from. The server counts days in UTC, so their names do too. */
export function periodChoices(now = new Date()) {
  const [year, month] = [now.getUTCFullYear(), now.getUTCMonth()]
  const quarter = new Date(Date.UTC(year, month - (month % 3) - 3, 1))
  return [
    ['30', 'Last 30 days'],
    ['month', `Last month (${monthName(new Date(Date.UTC(year, month - 1, 1)))})`],
    ['quarter', `Last quarter (Q${quarter.getUTCMonth() / 3 + 1} ${quarter.getUTCFullYear()})`],
    ['dates', 'Two dates'],
  ] as const
}
/** What is wrong with two typed dates, or nothing. */
export function datesProblem(from: Day, to: Day, today: Day) {
  if (!from || !to || from < '2000-01-01') return 'Choose the first and the last day.'
  if (from > to) return 'The first day is after the last one.'
  return to > today ? 'The last day is in the future.' : ''
}
export const spanText = ({ period: { first, last } }: Pick<Report, 'period'>) => (first === last ? shortDate(first) : `${shortDate(first)} to ${shortDate(last)}`)

/** The first reports of a scanner say more about the scanner than about the hosts. */
export const lookText = ({ scanners, kinds, findings, critical }: Report['firstLooks']) =>
  `${listed(scanners)} looked at ${placesText(kinds)} for the first time and found ${plural(findings, 'finding')}, ${num(critical)} critical. This is not a worse security state: these assets were not scanned before.`

export function hostTexts({ kinds, joinedKinds, leftKinds, then, now, thenDay, nowDay, joined, joinedCount, joinedFindings, joinedCritical, left, leftCount, leftFindings, leftCritical, joinedVersions, leftVersions }: Report['hosts']) {
  const of = (all: number, critical: number) => `${plural(all, 'finding')}, ${num(critical)} critical`
  const what = (count: number, of: Kinds) => (onlyHosts(of) ? num(count) : placesText(of))
  const seen = joinedVersions ? `${num(joinedVersions)} of these ${joinedVersions === 1 ? 'is a new version of an image' : 'are new versions of images'} that ${joinedVersions === 1 ? 'was' : 'were'} there before.` : 'This is not a worse security state: these assets were not scanned before.'
  return {
    // Of which kind they are is known for today only.
    number: now == null ? 'Not recorded' : (onlyHosts(kinds) ? num(now) : sum(Object.values(kinds)) === now ? `${num(now)}: ${placesText(kinds)}` : `${countOf(now, kinds)}${nowDay ? ` on ${dayAndMonth(nowDay)}` : ''}`) + (then == null || !thenDay ? '' : `, ${num(then)} on ${dayAndMonth(thenDay)}`),
    joined: joinedCount ? `${what(joinedCount, joinedKinds)}: ${nameText(joined, joinedCount)}. ${joinedFindings ? `${joinedCount > 1 ? 'They' : 'It'} brought ${of(joinedFindings, joinedCritical)}. ${seen}` : 'Nothing was found there so far.'}` : 'None',
    left: leftCount ? `${what(leftCount, leftKinds)}: ${nameText(left, leftCount)}. ${leftFindings ? `${leftCount > 1 ? 'They' : 'It'} had ${of(leftFindings, leftCritical)}. These do not count as fixed.${leftVersions ? ` ${num(leftVersions)} of these ${leftVersions === 1 ? 'was an older version of an image' : 'were older versions of images'} still in use.` : ''}` : 'No findings were known there.'}` : 'None',
  }
}
