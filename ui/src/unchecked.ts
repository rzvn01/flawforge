import { many, tr } from '@/lang'
import type { Host, Misfit, Unchecked } from '@/types'
import { num, plural, shortDate } from '@/words'

export const unknownSystems = tr('Not known whether Wazuh checks all systems')

/** Under a figure that lacks the flaws of these systems. */
export const besideFigure = (u: Unchecked | null | undefined, unknown?: boolean) => (unknown ? unknownSystems : u ? many(u.hosts, 'System seems unchecked on {n} host', 'System seems unchecked on {n} hosts') : undefined)

const names = ({ systems }: Unchecked) => (systems[0]?.name ?? '') + (systems.length > 1 ? ' ' + many(systems.length - 1, 'and {n} more system', 'and {n} more systems') : '')
/** The line under "Needs attention", without its number. */
export const uncheckedLine = (u: Unchecked) => many(u.hosts, 'host\'s system seems unchecked: {u}', 'hosts\' system seems unchecked: {u}', { u: names(u) })

const why = tr('It may not know this system, or all of them have every update. Check one of them by hand or with another scanner.')
export const uncheckedHost = (system: string) => tr('Wazuh reports no flaw of the system itself on any host with {system}. {why}', { system, why })
export const unsureHost = (system: string) => tr('Wazuh has reported findings of programs here, but none of the system itself ({system}). That can be right, or Wazuh does not check this system.', { system })
export const uncheckedReport = ({ systems }: Unchecked) => systems.map((s) => `${s.name} (${num(s.hosts)})`).join(', ')

/** What a list of programs that has lost a part means. Restarting the agent does not repair it in a cluster, so nothing here advises that. */
export const listLostHost = (missing: string) =>
  missing === '*'
    ? tr('The list of programs of this host has no packages of the system any more, so FlawForge does not count anything as removed there. Check its package database.')
    : tr('Wazuh\'s list of the programs of this host is not complete: {missing} is missing. FlawForge does not count anything as removed there. With one Wazuh manager the list is whole again within an hour or so; in a cluster it can stay like this until Wazuh is updated (Wazuh issue 41961).', { missing })

/** The findings and the list of programs of a host do not fit together. */
export const listWithoutHost = (missing: string, until?: string) =>
  tr('Wazuh reported findings of {missing} here while its list of the programs of this host did not have it. So the list may not be complete, and FlawForge does not count anything as removed there {x2}', { missing, x2: (until ? tr('until {until}, unless something else is missing by then.', { until: shortDate(until) }) : tr('until it has {missing} again.', { missing })) })

const programs = ({ programs: n, more }: Misfit) => (more ? tr('at least') + ' ' : '') + plural(n, 'program')

/** Wazuh goes on with findings of versions that are gone. They stay open, because nothing says what the new version has. */
export const reportedOldHost = (m: Misfit) =>
  tr('Wazuh reports findings here about versions that are not installed any more, for {m}: {name} {version}, for example, while its list of programs has {now}. These findings stay open until Wazuh takes them back, or someone decides about them. Whether the installed version has the same flaws is not known from them.', { m: programs(m), name: m.name, version: m.version, now: m.now })

/** A host that looks cleaner than others with the same programs. */
export const notJudgedHost = (m: Misfit) =>
  tr('This host may look cleaner than it is. Wazuh reports nothing here for {m}, although most other hosts with the same system and version have findings: for {name} {version}, for example{x4}. Check it by hand or with another scanner.', { m: programs(m), name: m.name, version: m.version, x4: m.of ? tr(', {x1} of {of}', { x1: num(m.with ?? 0), of: num(m.of) }) : '' })

/** Wazuh issue 41593: a flaw of this kernel is gone on all hosts as soon as there is a repaired one. */
export const kernelGapText = tr('Wazuh stops reporting a flaw of the kernel of Red Hat Enterprise Linux 9 and CentOS Stream 9 once there is a fixed kernel, also on hosts that do not have it (Wazuh issue 41593).')
export const kernelGapHost = tr('Kernel flaws can be missing on this host. {kernelGapText} Keep its kernel up to date, or check it with another scanner.', { kernelGapText })

/** What to look at on a host of which Wazuh says nothing. */
export const whyNoData = ({ wazuh }: Pick<Host, 'wazuh'>) =>
  wazuh?.status === 'never-connected'
    ? tr('Its agent has never connected: check that it is installed, that it runs, and that it reaches the Wazuh manager.')
    : wazuh && wazuh.status !== 'active'
      ? tr('Its agent is not connected now.')
      : tr('Check that its system is one for which Wazuh knows vulnerabilities, that the inventory (syscollector) is on in its agent, and whether it joined only lately.')
/** Why a host has no finding. */
export function nothingFound({ hadFindings, reported, noPrograms }: Pick<Host, 'hadFindings' | 'reported' | 'noPrograms'>) {
  if (hadFindings) return tr('Every finding here is gone.')
  if (reported) return tr('No scanner reports a finding here.')
  return noPrograms ? tr('Wazuh has no list of the programs of this host, so nothing was checked.') : tr('Wazuh reports no finding for this host, and does not say whether it checked it.')
}
