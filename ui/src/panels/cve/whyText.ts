// Why one host has a CVE, in words: for the panel, and as text for a colleague or a ticket.
import { tr } from '@/lang'
import { plain } from '@/pages/plan/planText'
import { kindNames, wazuh } from '@/scanners'
import { noFixText } from '@/noFix'
import type { BehindFinding, LastLook, Why } from '@/types'
import { fixText, moment, momentWithYear, shortDate } from '@/words'

export const notKnown = tr('Not known')

/** The limit, and who says it. A report can name one for each line of versions, so its own words come first. */
export function saysText({ fix, fixed, source, scanner, rule, noFix }: BehindFinding) {
  const limit = fixed ?? (fix ? fixText(fix) : (rule ?? (noFix && noFixText(noFix))))
  const who = source && source !== scanner ? tr('{source}, in {scanner}', { source, scanner }) : scanner
  return limit ? tr('{limit}, says {who}', { limit, who }) : tr('{notKnown}: {scanner} names no version', { notKnown, scanner })
}
const when = (look: LastLook, write: (at: string) => string) => {
  const { scanner, at, agentSeen, limits } = look
  const looked = at ? write(at) : tr('not known when')
  return `${scanner} ${looked}${agentSeen ? tr(', its agent was last heard of {agentSeen}', { agentSeen: write(agentSeen) }) : scanner === wazuh ? tr(', and it is not known when its agent was last heard of') : ''}${limits ? ` (${limits})` : ''}`
}
export const lookText = (look: LastLook) => when(look, moment)

/** Lines without any markup, so that they are the same in a mail, a chat and a ticket. */
export function reasonText(why: Why, state: string, address: string) {
  const { cve, name, kind, group, os, packages, seen, looks, stale, closes, unknown } = why
  const list = (title: string, lines: string[]) => (lines.length ? ['', title + ':', ...lines.map((line) => '- ' + plain(line))] : [])
  return [
    tr('Why {name} has {cve}', { name: plain(name), cve }),
    `${kindNames[kind][0]}: ${[name, os, group].filter(Boolean).map(plain).join(', ')}`,
    tr('State in FlawForge: {state}', { state }),
    ...packages.flatMap((p) => [
      '',
      tr('Package: {x1}', { x1: plain(p.pkg || notKnown) }),
      tr('Installed: {x1}', { x1: plain(p.version || notKnown) }),
      tr('Fixed in: {x1}', { x1: plain(saysText(p)) }),
      ...(p.rule ? [tr('Rule: {rule}', { rule: plain(p.rule) })] : []),
      tr('Where: {x1}', { x1: p.where?.map(plain).join(', ') ?? notKnown }),
      tr('Found by: {scanner}{x2}', { scanner: p.scanner, x2: p.kept ? tr(', but not in its last report') : '' }),
    ]),
    '',
    tr('First seen: {seen}', { seen: shortDate(seen) }),
    tr('Last look: {x1}', { x1: looks.map((look) => plain(when(look, momentWithYear))).join('; ') || notKnown }),
    ...(stale ? [plain(stale)] : []),
    ...list(tr('What closes it'), closes),
    ...list(tr('Not known'), unknown),
    '',
    address,
  ].join('\n')
}
