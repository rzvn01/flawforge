import type { Approver, AssetKind, Coverage, Day, Kinds, Level, Moment, NotFixed, PlanStep, SetRef, Summary, SupportCount, Unchecked, Versions, Work } from '@/types'

/** One figure at both ends. An end that nobody recorded is null. */
export interface Compared {
  then: number | null
  now: number | null
  thenDay: Day | null
  nowDay: Day | null
}
export interface RepairRow {
  name: string
  /** Fixes with a proof whose finding did not come back in the time, and those of them within the deadline. */
  fixes: number
  inTime: number
  median: number | null
  p90: number | null
  /** Open today: up to 30, 31 to 90, 91 to 180, more than 180 days old. */
  ages: number[]
}
/** then + new + reopened - fixed + other = now */
export interface Moves {
  then: number | null
  new: number
  reopened: number
  fixed: number
  other: number | null
  now: number | null
}
export interface Cause {
  /** Empty for CVEs that were gone before packages were remembered. */
  pkg: string
  hosts: number
  /** What the hosts are, with images and apps. */
  kinds: Kinds
  findings: number
  critical: number
  cves: number
  /** The CVE with the most findings. */
  top: string
}
export interface Causes {
  packages: Cause[]
  more: number
  moreFindings: number
  findings: number
  critical: number
}
export interface Report {
  /** The first day on which it was noted which hosts were scanned. */
  scansSince?: Day
  period: { id: string; first: Day; last: Day; name: string }
  scope: { kind: 'all' | 'team' | 'group'; id: string; name: string }
  made: Moment
  sentence: string
  /** Whose data is old, in sentences. */
  sources?: string[]
  /** The first day of the history, when it begins after the period does. */
  since: Day | null
  open: Compared
  /** With and without a decision; `criticalOpen` of them are open. */
  critical: Compared
  criticalOpen: number | null
  /** The parts of the change of the open findings, in words. */
  why?: string
  /** Sentences about rules that changed in this time and move a number without any work. */
  rules?: string[]
  /** Findings whose risk is accepted today, by severity, and those that another decision closes. */
  accepted: { findings: number; levels: number[]; exploited: number; others: number; new: number }
  exploited: Compared
  overdue: Compared
  unchecked?: Unchecked | null
  kernelGap?: number
  coverage?: Coverage | null
  /** Stored reports that could not be read at the start and at the end: the figures lack their findings. */
  unreadable?: { then: number; now: number }
  balance: { thenDay: Day | null; nowDay: Day | null; levels: Moves[]; all: Moves; onJoined: number }
  /** The sums of `repairs`. */
  fixes: { fixed: number; ontime: number; medianDays: number | null; reopened: number }
  repairs?: { from: Day | null; levels: RepairRow[]; teams: RepairRow[]; gone: number | null; decided: number; marked: number } & NotFixed
  /** Open findings today that somebody rated higher than the scanners do. Missing when there are none. */
  rated?: number
  fixed: Causes
  new: Causes
  hosts: Compared & {
    /** Today. */
    kinds: Kinds
    joinedKinds: Kinds
    leftKinds: Kinds
    joined: string[]
    joinedCount: number
    left: string[]
    leftCount: number
    joinedFindings: number
    joinedCritical: number
    leftFindings: number
    leftCritical: number
    /** Of the images: versions of one that was there before, or that is still there. */
    joinedVersions?: number
    leftVersions?: number
  }
  /** New findings on known hosts that came with the first report of another scanner. */
  firstLooks: { scanners: string[]; kinds: Kinds; findings: number; critical: number }
  decisions: {
    made: number
    byState: { state: string; n: number }[]
    risks: { cve: string; pkg: string; severity: Level; kev: boolean; applies: string; hosts: number; /** Empty for no end. */ expires: Day; owner: string; /** Who accepted it, and who approved that. */ by?: Approver & { approval?: Approver }; many?: SetRef }[]
    riskCount: number
  }
  next: { work?: Work; /** What the steps are for. */ kind: AssetKind; steps: PlanStep[]; open: number[]; overdue: number[]; lateHosts: number; lateKinds: Kinds; oldest: number; topHosts: Summary['topHosts']; support?: SupportCount[] }
  /** Missing without images, and when the period does not end today. */
  versions?: Versions
  trend: { day: Day; open: number; overdue: number }[]
}
