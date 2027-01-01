import { whyText } from '@/changes'
import { isUndecided, stateName } from '@/decisions'
import { cn } from '@/lib/cn'
import { useData } from '@/queries'
import { aScanner, theScanners, wazuh } from '@/scanners'
import type { HostDecision, Lost, SetRef, Summary } from '@/types'
import { signedOut } from '@/unreported'
import { plural, shortDate, personOf, localDay } from '@/words'
import { Cell } from './ui/table'

interface Line {
  text: string
  look?: 'late' | 'waits'
}
/** Why a finding is still open that nobody reports any more. */
// Not "Microsoft Windows Desktop Runtime", which is a program.
const systemBuild = /^(Microsoft Windows (Server )?(\d|XP|Vista)|macOS |Mac OS )/

export function lostText({ since, program, sure, checked, by, why, scans = 0, seen, runs, limit, flawed, missing, beside }: Lost) {
  if (why === 'updated' && seen) return `${by || 'Wazuh'} has not reported it since ${shortDate(since)}, and the package was updated: ${seen}. It is not confirmed that this version fixes it`
  if (by) return `Not in ${by} since ${shortDate(since)}, but not proven to be fixed: ${whyText(why) || whyText('unproven')}${scans ? ` (${plural(scans, 'scan')} looked for it since)` : ''}`
  if (!checked && flawed) return `Not in Wazuh since ${shortDate(since)}, but ${flawed} was in the list of programs when FlawForge last saw it`
  if (!checked) return `Wazuh does not report it at the moment (since ${shortDate(since)}). It stays open until something proves that it is fixed`
  if (why === 'versions-not-noted' && program) return `Not in Wazuh since ${shortDate(since)}, but nothing proves that ${program} does not have it: ${whyText(why)}`
  if (why === 'another-main-version' && program && seen) return `Not in Wazuh since ${shortDate(since)}. ${seen} is no longer in the list of programs; ${program} is. FlawForge cannot tell whether the finding is about it`
  if (why === signedOut && beside) return `Not in Wazuh since ${shortDate(since)}. ${beside}. A newer version alone does not show that the old one was replaced`
  if (why === signedOut) return `Not in Wazuh since ${shortDate(since)}. ${missing ? `${seen || 'Its program'} has not been in the list of programs since ${shortDate(missing)}` : `${seen || 'Its program'} is no longer in the list of programs`}. ${whyText(why)}`
  if (why) return `Not in Wazuh since ${shortDate(since)}, but not proven to be fixed: ${whyText(why)}${seen ? `. ${seen}` : ''}`
  if (runs) return `Not in Wazuh since ${shortDate(since)}: a kernel without it is installed. The host still runs ${program}, which has it`
  if (limit) return `Not in Wazuh since ${shortDate(since)}. Red Hat fixed it in ${limit}; installed is ${program}` + (sure ? '' : ', and it is not known whether that one is fixed')
  // A finding about the system itself. Such as after a move to another Windows: nothing says which build of it has the repair.
  if (program && !sure && systemBuild.test(program)) return `Not in Wazuh since ${shortDate(since)}, but nothing proves that ${program} has the fix. Look at the host, and mark it as checked`
  const what = !program ? 'it is not known whether its program is still there' : sure ? program + ' is still installed' : 'nothing proves that ' + program + ' does not have it'
  return `Not in Wazuh since ${shortDate(since)}, but ${what}`
}

/** The short form, for a finding that nobody has decided on: who lost it and since when says more than that it awaits review. */
export const lostSince = ({ since, by = wazuh }: Pick<Lost, 'since' | 'by'>) => `Not in ${by} since ${shortDate(since)}`

/** The finding was one of many on a list. */
export const togetherText = ({ cves, findings }: Pick<SetRef, 'cves' | 'findings'>) => (cves > 1 ? `together with ${plural(cves - 1, 'other CVE')}` : `one of ${plural(findings, 'finding')}`)

/** Who asks for something or said that it is fixed, with the username. */
export const claimant = ({ by, actor }: { by: string; actor: string }) => personOf({ name: by, actor })

/** What stands behind the state: a request, a fix check, the justification, and who owns the decision until when. */
function decisionLines(data: Summary, decision: HostDecision) {
  const { waiting, state, raised, closedBefore, exploitedLater, fixedLater, justification, owner, expires, rule, lost, markedBy, acceptedWith, by } = decision
  const unconfirmed = !!decision.unconfirmed
  const lines: Line[] = []
  // Nothing else in force on this host: the request is the state. Otherwise it stands next to the decision that applies.
  const asked = !!waiting && isUndecided(data, state) && !unconfirmed
  if (decision.unconfirmed) lines.push({ text: 'Fix not confirmed', look: 'late' }, { text: `marked by ${claimant(decision.unconfirmed)}, ${localDay(decision.unconfirmed.at)}` })
  // Nobody can confirm what no scanner reports. While its program is still there, that says more.
  const settled = !!markedBy && !!lost && !lost.flawed && !(lost.sure && lost.program)
  if (settled) lines.push({ text: `by ${markedBy}; ${lost.by || wazuh} no longer reports it` })
  else if (lost) lines.push({ text: lostText(lost) })
  if (waiting) {
    const what = `${waiting.edit && !asked ? 'Edit' : stateName(waiting.state)} by ${claimant(waiting)}`
    lines.push(asked ? { text: what } : { text: what + ' awaiting approval', look: 'waits' })
  }
  if (!unconfirmed) {
    if (exploitedLater != null) lines.push({ text: `Known to be exploited${exploitedLater && ' since ' + shortDate(exploitedLater)}; nothing says that this was known at the decision`, look: 'late' })
    if (fixedLater) lines.push({ text: 'A fix is available now; there was none when the risk was accepted', look: 'late' })
    if (raised) lines.push({ text: 'Severity changed since the decision', look: 'late' })
    if (closedBefore) lines.push({ text: 'An older decision had closed it; that needs a new approval' })
    if (state === 'fixed' && !lost) lines.push({ text: `waiting for ${theScanners(data)} to confirm` })
    const why = justification && data.justifications[justification]
    if (why) lines.push({ text: why })
    if (acceptedWith) lines.push({ text: togetherText(acceptedWith) })
    // It decides when somebody has to look again, so it comes before who made it.
    const ends = state === 'risk-accepted' ? (expires ? 'until ' + shortDate(expires) : 'no end date') : ''
    if (ends) lines.push({ text: ends })
    if (by && !settled) lines.push({ text: `by ${personOf(by)}, ${localDay(by.at)}${by.approval ? `, approved by ${personOf(by.approval)}` : ''}` })
    if (owner) lines.push({ text: owner + (expires && !ends ? ', until ' + shortDate(expires) : '') + (rule ? ', rule' : '') })
  }
  return { name: asked ? 'Awaiting approval' : stateName(state), asked, settled, unconfirmed, lines }
}

/** The decision in one or two words, where a table has no column for it. */
export function DecisionWord({ decision }: { decision: HostDecision }) {
  const data = useData()
  const { name, asked, unconfirmed } = decisionLines(data, decision)
  const open = isUndecided(data, decision.state) && !asked
  return <span className={cn(!open && 'font-medium text-ink')}>{unconfirmed ? 'Fix not confirmed' : open && decision.lost ? lostSince(decision.lost) : name}</span>
}

/** One decision cell for every list of hosts. */
export function DecisionCell({ decision, className }: { decision: HostDecision; className?: string }) {
  const data = useData()
  const { name, asked, settled, unconfirmed, lines } = decisionLines(data, decision)
  const open = isUndecided(data, decision.state) && !asked
  const lost = open && !unconfirmed ? decision.lost : undefined
  const marked = 'Marked as fixed' + (decision.unconfirmed ? ' by ' + claimant(decision.unconfirmed) : '')
  return (
    <Cell data-slot="decision" data-cut className={className} title={unconfirmed ? (decision.lost ? `${marked}. ${lostText(decision.lost)}` : `${marked}, but ${aScanner(data)} still reports it`) : (settled ? name + ' ' : '') + [...(lost ? [name] : []), ...lines.map((l) => l.text)].join('; ')}>
      <span className={cn(open ? 'text-muted' : 'font-medium', asked && 'text-action')}>{lost ? lostSince(lost) : name}</span>
      {lines.filter((l) => !lost || l.text !== lostText(lost)).map(({ text, look }) => (
        <small key={text} className={cn('ml-2 text-[13px] text-muted', look === 'late' && 'text-late', look === 'waits' && 'text-action')}>{text}</small>
      ))}
    </Cell>
  )
}
