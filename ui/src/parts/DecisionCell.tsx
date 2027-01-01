import { many, stop, tr } from '@/lang'
import { whyText } from '@/changes'
import { isUndecided, stateName } from '@/decisions'
import { cn } from '@/lib/cn'
import { useData } from '@/queries'
import { aScanner, theScanners, wazuh } from '@/scanners'
import type { HostDecision, Lost, SetRef, Summary } from '@/types'
import { signedOut } from '@/unreported'
import { shortDate, personOf, localDay } from '@/words'
import { Cell } from './ui/table'

interface Line {
  text: string
  look?: 'late' | 'waits'
}
/** Why a finding is still open that nobody reports any more. */
// Not "Microsoft Windows Desktop Runtime", which is a program.
const systemBuild = /^(Microsoft Windows (Server )?(\d|XP|Vista)|macOS |Mac OS )/

export function lostText({ since, program, sure, checked, by, why, scans = 0, seen, runs, limit, flawed, missing, beside }: Lost) {
  if (why === 'updated' && seen) return tr('{x1} has not reported it since {since}, and the package was updated: {seen}. It is not confirmed that this version fixes it', { x1: by || 'Wazuh', since: shortDate(since), seen })
  if (by) return tr('Not in {by} since {since}, but not proven to be fixed: {x3}{x4}', { by, since: shortDate(since), x3: whyText(why) || whyText('unproven'), x4: scans ? ' ' + many(scans, '({n} scan looked for it since)', '({n} scans looked for it since)') : '' })
  if (!checked && flawed) return tr('Not in Wazuh since {since}, but {flawed} was in the list of programs when FlawForge last saw it', { since: shortDate(since), flawed })
  if (!checked) return tr('Wazuh does not report it at the moment (since {since}). It stays open until something proves that it is fixed', { since: shortDate(since) })
  if (why === 'versions-not-noted' && program) return tr('Not in Wazuh since {since}, but nothing proves that {program} does not have it: {why}', { since: shortDate(since), program, why: whyText(why) })
  if (why === 'another-main-version' && program && seen) return tr('Not in Wazuh since {since}. {seen} is no longer in the list of programs; {program} is. FlawForge cannot tell whether the finding is about it', { since: shortDate(since), seen, program })
  if (why === signedOut && beside) return tr('Not in Wazuh since {since}. {beside}. A newer version alone does not show that the old one was replaced', { since: shortDate(since), beside })
  if (why === signedOut) return tr('Not in Wazuh since {since}. {x2}. {why}', { since: shortDate(since), x2: missing ? tr('{x1} has not been in the list of programs since {missing}', { x1: seen || tr('Its program'), missing: shortDate(missing) }) : tr('{x1} is no longer in the list of programs', { x1: seen || tr('Its program') }), why: whyText(why) })
  if (why) return tr('Not in Wazuh since {since}, but not proven to be fixed: {why}{x3}', { since: shortDate(since), why: whyText(why), x3: seen ? `. ${seen}` : '' })
  if (runs) return tr('Not in Wazuh since {since}: a kernel without it is installed. The host still runs {program}, which has it', { since: shortDate(since), program })
  if (limit) return tr('Not in Wazuh since {since}. Red Hat fixed it in {limit}; installed is {program}{x4}', { since: shortDate(since), limit, program, x4: (sure ? '' : tr(', and it is not known whether that one is fixed')) })
  // A finding about the system itself. Such as after a move to another Windows: nothing says which build of it has the repair.
  if (program && !sure && systemBuild.test(program)) return tr('Not in Wazuh since {since}, but nothing proves that {program} has the fix. Look at the host, and mark it as checked', { since: shortDate(since), program })
  const what = !program ? tr('it is not known whether its program is still there') : sure ? tr('{program} is still installed', { program }) : tr('nothing proves that {program} does not have it', { program })
  return tr('Not in Wazuh since {since}, but {what}', { since: shortDate(since), what })
}

/** The short form, for a finding that nobody has decided on: who lost it and since when says more than that it awaits review. */
export const lostSince = ({ since, by = wazuh }: Pick<Lost, 'since' | 'by'>) => tr('Not in {by} since {since}', { by, since: shortDate(since) })

/** The finding was one of many on a list. */
export const togetherText = ({ cves, findings }: Pick<SetRef, 'cves' | 'findings'>) => (cves > 1 ? many(cves - 1, 'together with {n} other CVE', 'together with {n} other CVEs') : many(findings, 'one of {n} finding', 'one of {n} findings'))

/** Who asks for something or said that it is fixed, with the username. */
export const claimant = ({ by, actor }: { by: string; actor: string }) => personOf({ name: by, actor })

/** What stands behind the state: a request, a fix check, the justification, and who owns the decision until when. */
function decisionLines(data: Summary, decision: HostDecision) {
  const { waiting, state, raised, closedBefore, exploitedLater, fixedLater, justification, owner, expires, rule, lost, markedBy, acceptedWith, by } = decision
  const unconfirmed = !!decision.unconfirmed
  const lines: Line[] = []
  // Nothing else in force on this host: the request is the state. Otherwise it stands next to the decision that applies.
  const asked = !!waiting && isUndecided(data, state) && !unconfirmed
  if (decision.unconfirmed) lines.push({ text: tr('Fix not confirmed'), look: 'late' }, { text: tr('marked by {unconfirmed}, {at}', { unconfirmed: claimant(decision.unconfirmed), at: localDay(decision.unconfirmed.at) }) })
  // Nobody can confirm what no scanner reports. While its program is still there, that says more.
  const settled = !!markedBy && !!lost && !lost.flawed && !(lost.sure && lost.program)
  if (settled) lines.push({ text: tr('by {markedBy}; {x2} no longer reports it', { markedBy, x2: lost.by || wazuh }) })
  else if (lost) lines.push({ text: lostText(lost) })
  if (waiting) {
    const what = tr('{x1} by {waiting}', { x1: waiting.edit && !asked ? tr('Edit#noun') : stateName(waiting.state), waiting: claimant(waiting) })
    lines.push(asked ? { text: what } : { text: tr('{what} awaiting approval', { what }), look: 'waits' })
  }
  if (!unconfirmed) {
    if (exploitedLater != null) lines.push({ text: tr('Known to be exploited{x1}; nothing says that this was known at the decision', { x1: exploitedLater && ' ' + tr('since {exploitedLater}', { exploitedLater: shortDate(exploitedLater) }) }), look: 'late' })
    if (fixedLater) lines.push({ text: tr('A fix is available now; there was none when the risk was accepted'), look: 'late' })
    if (raised) lines.push({ text: tr('Severity changed since the decision'), look: 'late' })
    if (closedBefore) lines.push({ text: tr('An older decision had closed it; that needs a new approval') })
    if (state === 'fixed' && !lost) lines.push({ text: tr('waiting for {data} to confirm', { data: theScanners(data) }) })
    const why = justification && data.justifications[justification]
    if (why) lines.push({ text: why })
    if (acceptedWith) lines.push({ text: togetherText(acceptedWith) })
    // It decides when somebody has to look again, so it comes before who made it.
    const ends = state === 'risk-accepted' ? (expires ? tr('until {expires}', { expires: shortDate(expires) }) : tr('no end date')) : ''
    if (ends) lines.push({ text: ends })
    if (by && !settled) lines.push({ text: tr('by {by}, {at}{x3}', { by: personOf(by), at: localDay(by.at), x3: by.approval ? tr(', approved by {approval}', { approval: personOf(by.approval) }) : '' }) })
    if (owner) lines.push({ text: owner + (expires && !ends ? tr(', until {expires}', { expires: shortDate(expires) }) : '') + (rule ? tr(', rule') : '') })
  }
  return { name: asked ? tr('Awaiting approval') : stateName(state), asked, settled, unconfirmed, lines }
}

/** The decision in one or two words, where a table has no column for it. */
export function DecisionWord({ decision }: { decision: HostDecision }) {
  const data = useData()
  const { name, asked, unconfirmed } = decisionLines(data, decision)
  const open = isUndecided(data, decision.state) && !asked
  return <span className={cn(!open && 'font-medium text-ink')}>{unconfirmed ? tr('Fix not confirmed') : open && decision.lost ? lostSince(decision.lost) : name}</span>
}

/** One decision cell for every list of hosts. */
export function DecisionCell({ decision, className }: { decision: HostDecision; className?: string }) {
  const data = useData()
  const { name, asked, settled, unconfirmed, lines } = decisionLines(data, decision)
  const open = isUndecided(data, decision.state) && !asked
  const lost = open && !unconfirmed ? decision.lost : undefined
  const marked = tr('Marked as fixed{x1}', { x1: (decision.unconfirmed ? ' ' + tr('by {unconfirmed}', { unconfirmed: claimant(decision.unconfirmed) }) : '') })
  return (
    <Cell data-slot="decision" data-cut className={className} title={unconfirmed ? (decision.lost ? `${marked}${stop()}${lostText(decision.lost)}` : tr('{marked}, but {data} still reports it', { marked, data: aScanner(data) })) : (settled ? name + ' ' : '') + [...(lost ? [name] : []), ...lines.map((l) => l.text)].join('; ')}>
      <span className={cn(open ? 'text-muted' : 'font-medium', asked && 'text-action')}>{lost ? lostSince(lost) : name}</span>
      {lines.filter((l) => !lost || l.text !== lostText(lost)).map(({ text, look }) => (
        <small key={text} className={cn('ml-2 text-[13px] text-muted', look === 'late' && 'text-late', look === 'waits' && 'text-action')}>{text}</small>
      ))}
    </Cell>
  )
}
