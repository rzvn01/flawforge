// The words and rules of decisions.
import { many, tr } from '@/lang'
import { onlyOne, aScanner, wazuh } from './scanners'
import type { CveDetail, ExpiryRule, HostDecision, Saved, Summary, Terms } from './types'
import { dayFromNow, nameOf, num } from './words'

/** Decisions that leave a finding open: the deadline keeps running. */
export const openDecisions = ['investigating', 'remediation-required']
// Nothing decided yet is "Awaiting review"; a person's claim is "Marked fixed", so that "Fixed" always means
// no scanner reports the finding any more.
const names: Partial<Record<string, string>> = { 'needs-review': tr('Awaiting review'), fixed: tr('Marked as fixed'), 'no-longer-reported': tr('Verified as removed'), open: tr('Open findings') }
export const stateName = (state = '') => names[state] ?? nameOf(state)
export const isUndecided = (data: Summary, state: string) => state === data.states[0]
export const isNew = (data: Summary, h: HostDecision) => isUndecided(data, h.state) && !h.rule && !h.waiting && !h.unconfirmed && !h.raised && !h.closedBefore && h.exploitedLater == null && !h.fixedLater
/** Decides on everything: rules, groups, lists, tickets. */
export const canEdit = (data: Summary) => data.user.edit && !data.stale
/** Decides at all: on everything, or only on the hosts of the own teams, one by one. */
export const decides = (user: Summary['user']) => user.edit || !!user.teamDecides
export const canReview = (data: Summary) => decides(data.user) && !data.stale
/** While Wazuh cannot be read, decisions rest for what it reports; what only other scanners report goes on. */
export const canDecide = (data: Summary, { hosts }: Pick<CveDetail, 'hosts'>) => decides(data.user) && (!data.stale || !hosts.some((h) => !h.scanners || h.scanners.includes(wazuh)))

const hints: Partial<Record<string, string>> = {
  investigating: tr('Still open: the deadline keeps running.'),
  'remediation-required': tr('Still open: the deadline keeps running until the fix is in.'),
  'risk-accepted': tr('Closed until the end date, or until someone ends it: the deadline stops.'),
  'not-affected': tr('Closed: the hosts are not affected.'),

  'no-longer-reported': tr('Closed until a scanner reports it again, or until the list of programs shows a version with the flaw. Then it is open with its first day, or has its earlier decision.'),
  duplicate: tr('Closed: tracked under another finding.'),
}
export const hintFor = (data: Summary, state: string, lost = false) =>
  state === 'fixed' && lost
    ? tr('Closed: it is no longer reported. It is open again when a scanner reports it, or when the list of programs shows a version with the flaw.')
    : state === 'fixed'
    ? many(data.fixVerifyDays, 'Stops the clock until {x1}. If {data} still reports it {n} day later, the earlier decision applies again, or the hosts return to review.', 'Stops the clock until {x1}. If {data} still reports it {n} days later, the earlier decision applies again, or the hosts return to review.', { x1: !onlyOne(data) ? tr('no scanner reports it any more') : tr('{data} no longer reports it', { data: aScanner(data) }), data: aScanner(data) })
    : state === 'false-positive'
      ? tr('Closed: {data} reported it by mistake.', { data: aScanner(data) })
      : (hints[state] ?? '')
export const expiryRule = (data: Summary, state: string): ExpiryRule => data.expiryRules[state] ?? 'required'

/** A decision that closes a finding without a fix has to say why, where the settings ask for it. The server checks the same. */
export const needsReason = (data: Summary, { state, justification, expires }: Terms, severe: boolean) =>
  (state === 'risk-accepted' && expires === noEnd) ||
  data.ruleStates.includes(state) && !(state === 'not-affected' && justification) && (data.reasonRequired === 'always' || (data.reasonRequired === 'critical' && severe))

/** The line for the preview when this decision has to be approved; empty when it applies at once. */
export const approvalNote = (data: Summary, state: string, lost = false) =>
  data.approval !== 'off' && (data.ruleStates.includes(state) || state === 'no-longer-reported' || (state === 'fixed' && lost))
    ? tr('{x1} has to approve this. Until then the findings stay awaiting review.', { x1: (data.approval === 'admin' ? tr('Another administrator') : tr('A colleague')) })
    : ''

/** The program with the flaw that the list of programs last showed, although nobody reports the finding any more. */
const flawedNow = ({ lost }: Pick<HostDecision, 'lost'>) => lost && (lost.flawed ?? (lost.sure ? lost.program : undefined))
/** What to say before somebody closes findings as fixed or gone whose programs were still there as they were. */
export function stillInstalled(data: Summary, state: string, findings: Pick<HostDecision, 'lost'>[]) {
  const there = findings.map(flawedNow).filter((name) => name != null)
  return stillThere(data, state, there.length, findings.length, there[0])
}
export function stillThere(data: Summary, state: string, n = 0, of = 0, such = '') {
  const gone = state === 'no-longer-reported'
  if (!n || (state !== 'fixed' && !gone)) return ''
  const seen = of === 1 ? tr('The list of programs last showed {such}, a version with the flaw.', { such }) : tr('For {n1} of these {of}, the list of programs last showed a version with the flaw, such as {such}.', { n1: num(n), of: num(of), such })
  const when = gone ? tr('as soon as it shows that again, within about 6 hours') : many(data.fixVerifyDays, 'after {n} day when it has shown that again by then', 'after {n} days when it has shown that again by then')
  return many(n, '{seen} This finding is open again {when}. If the flaw does no harm there, choose "Not affected" or "Risk accepted".', '{seen} These findings are open again {when}. If the flaw does no harm there, choose "Not affected" or "Risk accepted".', { seen, when })
}

/** Without an owner team that exists, the first team or the analyst owns the decision. */
export function newTerms(data: Summary, start: Partial<Terms>): Terms {
  const { owners, user } = data
  const owner = owners.length ? (owners.find((o) => o.id === start.owner) ?? owners[0])?.id : (start.owner ?? user.name)
  return { state: 'investigating', justification: '', expires: '', reason: '', ...start, owner: owner ?? '' }
}
/** In place of a date: an accepted risk without an end. The server wants to be told, so that no date is forgotten. */
export const noEnd = 'never'
/** A decision that needs an end date gets the usual one to start with. */
export const withState = (data: Summary, state: string, terms: Terms): Partial<Terms> => ({
  state,
  ...(expiryRule(data, state) !== 'required' && terms.expires === noEnd && { expires: '' }),
  ...(expiryRule(data, state) === 'required' && !terms.expires && { expires: dayFromNow(data.defaultExpiryDays) }),
})
/** A closed decision for versions that nobody has seen yet ends on the usual day too, unless somebody clears it. */
export const usualEnd = (data: Summary, state: string | undefined, terms: Terms): Partial<Terms> => (state && !terms.expires && expiryRule(data, state) === 'optional' ? { expires: dayFromNow(data.defaultExpiryDays) } : {})
/** Only what counts for the chosen decision: an end date or a justification that is hidden is not sent. */
export const toSend = (data: Summary, t: Terms): Terms => ({
  ...t,
  expires: expiryRule(data, t.state) === 'none' ? '' : t.expires,
  justification: t.state === 'not-affected' ? t.justification : '',
})

/** What a person reads after saving: "3 decisions saved on web-1, 2 were there already". */
export function savedText({ ids, waiting, unchanged = 0 }: Saved, where = '') {
  if (!ids.length) return many(unchanged, 'Nothing changed: the same decision is there already', 'Nothing changed: the same decisions are there already')
  return (waiting ? many(ids.length, '{n} decision sent for approval', '{n} decisions sent for approval') : many(ids.length, '{n} decision saved', '{n} decisions saved')) + where + (unchanged ? many(unchanged, ', {n} was there already', ', {n} were there already') : '')
}
