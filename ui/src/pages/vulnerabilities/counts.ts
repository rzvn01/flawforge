import type { Params } from '@/address'
import type { CveRow, List, Summary } from '@/types'
import { sum } from '@/words'

/** What each filter lists together with the others that are set; null where that is not known. */
export interface Counts {
  kev: number | null
  overdue: number
  mine: number
  /** Assigned to the person who asks. */
  me: number | null
  unconfirmed: number
  unreported: number
  /** Their program is not in the list of its host. */
  unlisted: number
  /** In the order of the states. Without other filters these are the figures of the whole fleet. */
  states: number[]
}

export function countsOf(data: Summary, params: Params, { risk, scope }: Pick<List<CveRow>, 'risk' | 'scope'>): Counts {
  const levels = params.severity?.split(',')
  return {
    kev: data.feeds.loaded ? (risk?.kev ?? data.kevCVEs) : null,
    overdue: risk?.overdue ?? data.overdue,
    mine: risk?.mine ?? 0,
    me: risk?.taken ?? null,
    unconfirmed: risk?.unconfirmed ?? 0,
    unreported: risk?.unreported ?? 0,
    unlisted: risk?.unlisted ?? 0,
    states: (scope ?? data.byStatus).map((row) => sum(row.filter((_, i) => !levels || levels.includes(data.levels[i] ?? '')))),
  }
}
