// One decision for many findings: what it can be about, and its words.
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
  exploited: ['known exploited', 'known exploited'],
  likely: ['likely to be exploited soon', 'likely to be exploited soon'],
  higher: ['with a higher severity', 'with a higher severity'],
  unrated: ['without a severity', 'without a severity'],
  decided: ['with a decision', 'with a decision'],
  asked: ['awaiting approval', 'awaiting approval'],
  unreported: ['no longer reported', 'no longer reported'],
  listed: ['listed under another package', 'listed under another package'],
  nobuild: ['on an image whose build is not known', 'on images whose build is not known'],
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
  text: open ? share(count, open).replace('<', 'less than ').replace('>', 'more than ') : '0%',
  most: !!open && 2 * count >= open,
})

const ends: Record<string, string> = { revoked: 'Revoked', rejected: 'Rejected', withdrawn: 'Withdrawn', undone: 'Undone', expired: 'Ended on its date', 'expired-without-approval': 'Ended without approval', unreadable: 'Cannot be read, so it holds for nothing' }
export const endText = ({ how, at }: SetEnding) => (ends[how] ?? how) + (at ? ' ' + shortDate(at.slice(0, 10)) : '')

/** What came back and awaits review, apart from what is gone. */
export const cameBack = (back: BackCount[]) => back.filter((b) => b.why !== 'gone').reduce((n, b) => n + b.count, 0)
export const isGone = (back: BackCount[]) => back.find((b) => b.why === 'gone')?.count ?? 0
