import { locale, many, stop, tr } from '@/lang'
import type { Day } from '@/types'
import { countOf, kindsOf, listed, placesText } from '@/scanners'
import type { Kinds } from '@/types'
import { dayAndMonth, levelName, num, plural, shortDate, share, sum } from '@/words'
import type { Compared, Report } from './types'

const onlyHosts = (kinds: Kinds) => kindsOf(kinds).every((kind) => kind === 'host')

/** How a figure changed, in words under it. */
export function changeText({ then, now, thenDay }: Compared) {
  if (now == null) return tr('not recorded')
  if (then == null || !thenDay) return tr('nothing earlier to compare with')
  const by = now - then
  const part = then ? ` (${share(Math.abs(by), then)})` : ''
  const values = { n: num(Math.abs(by)), part, day: dayAndMonth(thenDay), then: num(then) }
  return by > 0 ? tr('{n} more{part} than on {day}: {then}', values) : by < 0 ? tr('{n} fewer{part} than on {day}: {then}', values) : tr('the same as on {day}: {then}', values)
}
/** Critical findings count with and without a decision, unlike the open ones beside them. */
export function criticalText({ critical, criticalOpen }: Pick<Report, 'critical' | 'criticalOpen'>) {
  const closed = (critical.now ?? 0) - (criticalOpen ?? 0)
  return changeText(critical) + (criticalOpen != null && closed > 0 ? criticalOpen ? many(criticalOpen, '. {n} of them is open, {closed} closed by a decision', '. {n} of them are open, {closed} closed by a decision', { closed: num(closed) }) : tr('. None of them are open, {closed} closed by a decision', { closed: num(closed) }) : '')
}
/** "Open findings, 1,287 fewer" */
export function movedText({ then, now }: Compared) {
  const by = (now ?? 0) - (then ?? 0)
  const values = { n: num(Math.abs(by)) }
  return by > 0 ? tr('Open findings, {n} more', values) : by < 0 ? tr('Open findings, {n} fewer', values) : tr('Open findings, the same number')
}
/** What is accepted today, by severity. */
export function acceptedText({ findings, levels, exploited }: Report['accepted']) {
  if (!findings) return ''
  const by = [4, 3, 2, 1, 0].flatMap((i) => (levels[i] ? [`${num(levels[i])} ${levelName(i).toLocaleLowerCase(locale())}`] : []))
  return many(exploited, 'The risk of {findings} is accepted today: {x2}. {x3} of them is known exploited.', 'The risk of {findings} is accepted today: {x2}. {x3} of them are known exploited.', { findings: plural(findings, 'finding'), x2: by.join(', '), x3: exploited ? num(exploited) : tr('None') })
}
/** Nothing past due is good news only when something is open at all. */
export function onTimeText(open: number, { findings, others }: Report['accepted']) {
  if (open || !(findings + others)) return open ? tr('Every open finding is within its deadline.') : tr('No finding is open.')
  return many(findings, 'Nothing is open, because decisions close what was found: {n} finding accepted{x1}.', 'Nothing is open, because decisions close what was found: {n} findings accepted{x1}.', { x1: others ? tr(', {others} closed in another way', { others: num(others) }) : '' })
}
/** A change with its sign. */
export const signed = (n: number) => (n > 0 ? '+' : n < 0 ? '−' : '') + num(Math.abs(n))

/** The CVEs behind a package: "CVE-1 and 18 more". */
export const cveText = ({ top, cves }: { top: string; cves: number }) => top + (cves > 1 ? ' ' + tr('and {x1} more', { x1: num(cves - 1) }) : '')
export const nameText = (names: string[], count: number) => names.join(', ') + (count > names.length ? ' ' + tr('and {x1} more', { x1: num(count - names.length) }) : '')

const monthName = (at: Date) => at.toLocaleDateString(locale(), { month: 'long', year: 'numeric', timeZone: 'UTC' })
/** The periods to choose from. The server counts days in UTC, so their names do too. */
export function periodChoices(now = new Date()) {
  const [year, month] = [now.getUTCFullYear(), now.getUTCMonth()]
  const quarter = new Date(Date.UTC(year, month - (month % 3) - 3, 1))
  return [
    ['30', tr('Last 30 days')],
    ['month', tr('Last month ({x1})', { x1: monthName(new Date(Date.UTC(year, month - 1, 1))) })],
    ['quarter', tr('Last quarter (Q{x1} {x2})', { x1: quarter.getUTCMonth() / 3 + 1, x2: quarter.getUTCFullYear() })],
    ['dates', tr('Two dates')],
  ] as const
}
/** What is wrong with two typed dates, or nothing. */
export function datesProblem(from: Day, to: Day, today: Day) {
  if (!from || !to || from < '2000-01-01') return tr('Choose the first and the last day.')
  if (from > to) return tr('The first day is after the last one.')
  return to > today ? tr('The last day is in the future.') : ''
}
export const spanText = ({ period: { first, last } }: Pick<Report, 'period'>) => (first === last ? shortDate(first) : tr('{first} to {last}', { first: shortDate(first), last: shortDate(last) }))

/** The first reports of a scanner say more about the scanner than about the hosts. */
export const lookText = ({ scanners, kinds, findings, critical }: Report['firstLooks']) =>
  many(findings, '{scanners} looked at {kinds} for the first time and found {n} finding, {critical} critical. This is not a worse security state: these assets were not scanned before.', '{scanners} looked at {kinds} for the first time and found {n} findings, {critical} critical. This is not a worse security state: these assets were not scanned before.', { scanners: listed(scanners), kinds: placesText(kinds), critical: num(critical) })

export function hostTexts({ kinds, joinedKinds, leftKinds, then, now, thenDay, nowDay, joined, joinedCount, joinedFindings, joinedCritical, left, leftCount, leftFindings, leftCritical, joinedVersions, leftVersions }: Report['hosts']) {
  const of = (all: number, critical: number) => many(all, '{n} finding, {critical} critical', '{n} findings, {critical} critical', { critical: num(critical) })
  const what = (count: number, of: Kinds) => (onlyHosts(of) ? num(count) : placesText(of))
  const seen = joinedVersions ? many(joinedVersions, '{n} of these is a new version of an image that was there before.', '{n} of these are new versions of images that were there before.') : tr('This is not a worse security state: these assets were not scanned before.')
  return {
    // Of which kind they are is known for today only.
    number: now == null ? tr('Not recorded') : (onlyHosts(kinds) ? num(now) : sum(Object.values(kinds)) === now ? `${num(now)}: ${placesText(kinds)}` : `${countOf(now, kinds)}${nowDay ? ' ' + tr('on {nowDay}', { nowDay: dayAndMonth(nowDay) }) : ''}`) + (then == null || !thenDay ? '' : tr(', {then} on {thenDay}', { then: num(then), thenDay: dayAndMonth(thenDay) })),
    joined: joinedCount ? `${what(joinedCount, joinedKinds)}: ${nameText(joined, joinedCount)}${stop()}${joinedFindings ? many(joinedCount, 'It brought {joinedFindings}. {seen}', 'They brought {joinedFindings}. {seen}', { joinedFindings: of(joinedFindings, joinedCritical), seen }) : tr('Nothing was found there so far.')}` : tr('None'),
    left: leftCount ? `${what(leftCount, leftKinds)}: ${nameText(left, leftCount)}${stop()}${leftFindings ? many(leftCount, 'It had {leftFindings}. These do not count as fixed.{x3}', 'They had {leftFindings}. These do not count as fixed.{x3}', { leftFindings: of(leftFindings, leftCritical), x3: leftVersions ? ' ' + many(leftVersions, '{n} of these was an older version of an image still in use.', '{n} of these were older versions of images still in use.') : '' }) : tr('No findings were known there.')}` : tr('None'),
  }
}
