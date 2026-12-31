// Why one host has a CVE, in words: for the panel, and as text for a colleague or a ticket.
import { plain } from '@/pages/plan/planText'
import { kindNames, wazuh } from '@/scanners'
import { noFixText } from '@/noFix'
import type { BehindFinding, LastLook, Why } from '@/types'
import { fixText, moment, momentWithYear, shortDate } from '@/words'

export const notKnown = 'Not known'

/** The limit, and who says it. A report can name one for each line of versions, so its own words come first. */
export function saysText({ fix, fixed, source, scanner, rule, noFix }: BehindFinding) {
  const limit = fixed ?? (fix ? fixText(fix) : (rule ?? (noFix && noFixText(noFix))))
  const who = source && source !== scanner ? `${source}, in ${scanner}` : scanner
  return limit ? `${limit}, says ${who}` : `${notKnown}: ${scanner} names no version`
}
const when = (look: LastLook, write: (at: string) => string) => {
  const { scanner, at, agentSeen, limits } = look
  const looked = at ? write(at) : 'not known when'
  return `${scanner} ${looked}${agentSeen ? `, its agent was last heard of ${write(agentSeen)}` : scanner === wazuh ? ', and it is not known when its agent was last heard of' : ''}${limits ? ` (${limits})` : ''}`
}
export const lookText = (look: LastLook) => when(look, moment)

/** Lines without any markup, so that they are the same in a mail, a chat and a ticket. */
export function reasonText(why: Why, state: string, address: string) {
  const { cve, name, kind, group, os, packages, seen, looks, stale, closes, unknown } = why
  const list = (title: string, lines: string[]) => (lines.length ? ['', title + ':', ...lines.map((line) => '- ' + plain(line))] : [])
  return [
    `Why ${plain(name)} has ${cve}`,
    `${kindNames[kind][0]}: ${[name, os, group].filter(Boolean).map(plain).join(', ')}`,
    `State in FlawForge: ${state}`,
    ...packages.flatMap((p) => [
      '',
      `Package: ${plain(p.pkg || notKnown)}`,
      `Installed: ${plain(p.version || notKnown)}`,
      `Fixed in: ${plain(saysText(p))}`,
      ...(p.rule ? [`Rule: ${plain(p.rule)}`] : []),
      `Where: ${p.where?.map(plain).join(', ') ?? notKnown}`,
      `Found by: ${p.scanner}${p.kept ? ', but not in its last report' : ''}`,
    ]),
    '',
    `First seen: ${shortDate(seen)}`,
    `Last look: ${looks.map((look) => plain(when(look, momentWithYear))).join('; ') || notKnown}`,
    ...(stale ? [plain(stale)] : []),
    ...list('What closes it', closes),
    ...list('Not known', unknown),
    '',
    address,
  ].join('\n')
}
