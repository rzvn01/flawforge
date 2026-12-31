// Why a control cannot be used now. It stays in sight and says so in its title.
import type { Params } from '@/address'
import { canDecide, decides } from '@/decisions'
import { listed } from '@/scanners'
import type { AssetKind, CveDetail, DecisionRow, Summary } from '@/types'

type Who = Pick<Summary, 'user' | 'stale'>
const paused = 'Decisions about what Wazuh reports are paused until it is read again'
const readOnly = 'Your role can view findings, but not decide on them. Ask an analyst or an administrator'

/** For what an analyst does besides decisions, such as "write comments". Nothing when the person can use it. */
export function whyNotAnalyst({ user, stale }: Who, what: string) {
  if (!user.edit) return user.teamDecides ? `Only people who see all hosts can ${what}` : `Only an analyst or an administrator can ${what}`
  return stale ? paused : undefined
}
/** For what only administrators change, and what a demo does not do. */
export function whyNotAdmin({ user, demo }: Pick<Summary, 'user' | 'demo'>, what: string) {
  if (!user.admin) return `Only an administrator can ${what}`
  return demo ? 'This is off in the demo' : undefined
}
export const whyNoTake = ({ user }: Pick<Summary, 'user'>) => (user.edit ? undefined : user.teamDecides ? 'Only analysts who see all hosts can assign findings to themselves' : 'Only analysts can assign findings to themselves')

/** For connections and ticket systems, when the server does not let the pages change them. */
export const switchedOff = 'Changes on this page are switched off by the configuration of the server'

/** For what is about any host: requests, approvals and decisions for groups, with rules or for many findings. */
export function whyNotAll({ user, stale }: Who) {
  if (!user.edit) return user.teamDecides ? 'Your role decides on the hosts of your teams one by one' : readOnly
  return stale ? paused : undefined
}
/** The same for many findings at once. `pending` is how many await review. */
export const whyNotMany = (data: Who, pending = 1) => whyNotAll(data) ?? (pending ? undefined : 'No finding awaits review here')
/** For many findings of a list with filters. Such a decision knows a group, a team and a kind; without the other filters it would cover what the list leaves out. */
export function whyNotWithin({ critical, window, system, scanner, versions }: Params, kind: AssetKind = 'host') {
  const filters: [unknown, string][] = [
    [critical === 'yes', `business-critical ${kind}s`],
    [window, 'one maintenance window'],
    [system, 'one edition and version of an operating system'], // a decision has whole families, such as Ubuntu 22.04
    [scanner, 'one scanner'],
    [versions === 'newest', 'the newest versions of images'],
  ]
  const lost = filters.flatMap(([set, name]) => (set ? [name] : []))
  return lost.length ? `A decision for many findings cannot be limited to ${listed(lost)}. Remove ${lost.length > 1 ? 'these filters' : 'this filter'} first` : undefined
}

/** For decisions on single hosts. */
export function whyNoReview({ user, stale }: Who) {
  if (!decides(user)) return readOnly
  return stale ? paused : undefined
}
/** The same for the hosts of one CVE: what only other scanners report goes on during a pause. */
export const whyNoReviewOf = (data: Summary, cve: Pick<CveDetail, 'hosts'>) => (canDecide(data, cve) ? undefined : whyNoReview(data))
/** For a decision on a CVE that also covers hosts by group or by rule. */
export const whyNoRule = (data: Summary, cve: Pick<CveDetail, 'hosts'>) => (data.user.edit ? whyNoReviewOf(data, cve) : whyNotAll(data))

/** For a change of one decision. Who decides only on the hosts of the own teams changes only what was decided that way. */
export function whyNoChange(data: Who, { byTeam, editWaiting }: Pick<DecisionRow, 'byTeam'> & Partial<Pick<DecisionRow, 'editWaiting'>>) {
  const { user, stale } = data
  if (!decides(user)) return readOnly
  if (!user.edit && !byTeam) return 'Only an analyst or an administrator can change this decision'
  if (stale) return paused
  return editWaiting ? 'An edit of this decision is awaiting approval' : undefined
}
/** For the approval of one decision that waits. */
export function whyNoApproval(data: Who & Pick<Summary, 'approval'>, decision: Pick<DecisionRow, 'byTeam' | 'mayApprove' | 'outdated'>) {
  const why = whyNoChange(data, { byTeam: decision.byTeam })
  if (why) return why
  if (!decision.mayApprove) return data.approval === 'admin' ? 'Another administrator has to approve it' : 'Another person has to approve it'
  return decision.outdated ? 'The decision that it changes has ended' : undefined
}
/** For the approval of all that a page of the list shows and that can be approved from there. */
export function whyNoneToApprove(data: Who & Pick<Summary, 'toApprove'>, rows: DecisionRow[]) {
  const why = whyNotAll(data)
  if (why) return why
  if (!data.toApprove) return 'Nothing is awaiting your approval'
  if (rows.some(canApproveHere)) return
  return rows.some((e) => e.many && e.mayApprove) ? 'Open a decision for many findings to look at its list and approve it' : 'Nothing on this page is for you to approve'
}
/** Nobody approves a decision for many findings without its list. */
export const canApproveHere = (e: DecisionRow) => !!e.mayApprove && !e.outdated && !e.many
