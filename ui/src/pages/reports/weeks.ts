import type { Changes, Day } from '@/types'

const mondayOf = (at: number): Day => new Date(at - ((new Date(at).getUTCDay() + 6) % 7) * 86400000).toISOString().slice(0, 10)
/** Fixed and reopened findings per week, from Monday to Sunday; the last one is this week so far. At most half a year. */
export function weeksOf({ perDay, since }: Pick<Changes, 'perDay' | 'since'>, now = Date.now()) {
  const thisWeek = mondayOf(now)
  const weeks = new Map<Day, { fixed: number; reopened: number }>()
  for (const { day, kind, n } of perDay) {
    const week = mondayOf(Date.parse(day))
    const counts = weeks.get(week) ?? { fixed: 0, reopened: 0 }
    counts[kind] += n
    weeks.set(week, counts)
  }
  // A week without a change counts too, from the first one there is.
  const first = [...weeks.keys()].sort()[0]
  if (first) for (let at = Date.parse(first); at <= Date.parse(thisWeek); at += 7 * 86400000) weeks.set(mondayOf(at), weeks.get(mondayOf(at)) ?? { fixed: 0, reopened: 0 })
  return [...weeks]
    .map(([week, counts]) => ({ week, ...counts, soFar: week === thisWeek }))
    .filter(({ week, soFar }) => week >= since || soFar)
    .sort((a, b) => a.week.localeCompare(b.week))
    .slice(-26)
}
