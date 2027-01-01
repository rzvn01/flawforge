// One decision for many findings: what it can be about, and its words.
import { tr } from '@/lang'
import type { Params } from './address'
import type { BackCount, SetChoice, SetEnding } from './types'
import { share, shortDate } from './words'

/** Severity always has a value in a form. */
export type Choice = Partial<SetChoice>

export const usualSetDays = 30
const longestSet = 90
/** With High it can last 30 days; the server says the same. */
export const longestDays = ({ severity }: Choice, most: number) => Math.min(severity === 'high' ? usualSetDays : longestSet, most)
export const usualChoice = (start: Choice): Choice => ({ severity: 'medium', ...start })

/** The choice as the parameters of the file with everything on the list. */
export const manyFile = ({ noFix, ...choice }: Choice): Record<string, string> =>
  Object.fromEntries(Object.entries({ ...choice, noFix: noFix ? 'true' : '' }).flatMap(([name, value]) => (value ? [[name, value]] : [])))

const left: Record<string, [one: string, many: string]> = {
  critical: ['critical', 'critical'],
  exploited: [tr('known exploited'), tr('known exploited')],
  likely: [tr('likely to be exploited soon'), tr('likely to be exploited soon')],
  higher: [tr('with a higher severity'), tr('with a higher severity')],
  unrated: [tr('without a severity'), tr('without a severity')],
  decided: [tr('with a decision'), tr('with a decision')],
  asked: [tr('awaiting approval'), tr('awaiting approval')],
  unreported: [tr('no longer reported'), tr('no longer reported')],
  listed: [tr('listed under another package'), tr('listed under another package')],
  nobuild: [tr('on an image whose build is not known'), tr('on images whose build is not known')],
}
export const leftWords = (why: string, count: number) => left[why]?.[count === 1 ? 0 : 1] ?? why

/** The list of vulnerabilities with what was left out, or nothing where that list cannot be narrowed to it. */
export function leftFilters(why: string, { package: pkg, noFix, group, team, system, kind }: Choice): Params | undefined {
  if (noFix || system) return
  const within = { pkg, group, team, kind }
  if (why === 'critical') return { ...within, state: 'open', severity: 'critical' }
  if (why === 'exploited') return { ...within, state: 'open', kev: 'yes' }
  if (why === 'unrated') return { ...within, state: 'open', severity: 'unknown' }
  if (why === 'unreported') return { ...within, state: 'open', unreported: 'yes' }
  return
}

/** How much of what is open on the hosts goes at once. From half of it on, the page warns. */
export const shareText = (count: number, open: number) => ({
  text: open ? share(count, open).replace('<', tr('less than') + ' ').replace('>', tr('more than') + ' ') : '0%',
  most: !!open && 2 * count >= open,
})

const ends: Record<string, string> = { revoked: tr('Revoked'), rejected: tr('Rejected'), withdrawn: tr('Withdrawn'), undone: tr('Undone'), expired: tr('Ended on its date'), 'expired-without-approval': tr('Ended without approval'), unreadable: tr('Cannot be read, so it holds for nothing') }
export const endText = ({ how, at }: SetEnding) => (ends[how] ?? how) + (at ? ' ' + shortDate(at.slice(0, 10)) : '')

/** What came back and awaits review, apart from what is gone. */
export const cameBack = (back: BackCount[]) => back.filter((b) => b.why !== 'gone').reduce((n, b) => n + b.count, 0)
export const isGone = (back: BackCount[]) => back.find((b) => b.why === 'gone')?.count ?? 0
