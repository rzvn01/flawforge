import type { Host, Misfit, Unchecked } from '@/types'
import { num, plural, shortDate } from '@/words'

export const unknownSystems = 'Not known whether Wazuh checks all systems'

/** Under a figure that lacks the flaws of these systems. */
export const besideFigure = (u: Unchecked | null | undefined, unknown?: boolean) => (unknown ? unknownSystems : u ? `System seems unchecked on ${plural(u.hosts, 'host')}` : undefined)

const names = ({ systems }: Unchecked) => (systems[0]?.name ?? '') + (systems.length > 1 ? ` and ${plural(systems.length - 1, 'more system')}` : '')
/** The line under "Needs attention", without its number. */
export const uncheckedLine = (u: Unchecked) => `${u.hosts === 1 ? "host's" : "hosts'"} system seems unchecked: ${names(u)}`

const why = 'It may not know this system, or all of them have every update. Check one of them by hand or with another scanner.'
export const uncheckedHost = (system: string) => `Wazuh reports no flaw of the system itself on any host with ${system}. ${why}`
export const unsureHost = (system: string) => `Wazuh has reported findings of programs here, but none of the system itself (${system}). That can be right, or Wazuh does not check this system.`
export const uncheckedReport = ({ systems }: Unchecked) => systems.map((s) => `${s.name} (${num(s.hosts)})`).join(', ')

/** What a list of programs that has lost a part means. Restarting the agent does not repair it in a cluster, so nothing here advises that. */
export const listLostHost = (missing: string) =>
  missing === '*'
    ? 'The list of programs of this host has no packages of the system any more, so FlawForge does not count anything as removed there. Check its package database.'
    : `Wazuh's list of the programs of this host is not complete: ${missing} is missing. FlawForge does not count anything as removed there. With one Wazuh manager the list is whole again within an hour or so; in a cluster it can stay like this until Wazuh is updated (Wazuh issue 41961).`

/** The findings and the list of programs of a host do not fit together. */
export const listWithoutHost = (missing: string, until?: string) =>
  `Wazuh reported findings of ${missing} here while its list of the programs of this host did not have it. So the list may not be complete, and FlawForge does not count anything as removed there ` +
  (until ? `until ${shortDate(until)}, unless something else is missing by then.` : `until it has ${missing} again.`)

const programs = ({ programs: n, more }: Misfit) => (more ? 'at least ' : '') + plural(n, 'program')

/** Wazuh goes on with findings of versions that are gone. They stay open, because nothing says what the new version has. */
export const reportedOldHost = (m: Misfit) =>
  `Wazuh reports findings here about versions that are not installed any more, for ${programs(m)}: ${m.name} ${m.version}, for example, while its list of programs has ${m.now}. These findings stay open until Wazuh takes them back, or someone decides about them. Whether the installed version has the same flaws is not known from them.`

/** A host that looks cleaner than others with the same programs. */
export const notJudgedHost = (m: Misfit) =>
  `This host may look cleaner than it is. Wazuh reports nothing here for ${programs(m)}, although most other hosts with the same system and version have findings: for ${m.name} ${m.version}, for example${m.of ? `, ${num(m.with ?? 0)} of ${num(m.of)}` : ''}. Check it by hand or with another scanner.`

/** Wazuh issue 41593: a flaw of this kernel is gone on all hosts as soon as there is a repaired one. */
export const kernelGapText = 'Wazuh stops reporting a flaw of the kernel of Red Hat Enterprise Linux 9 and CentOS Stream 9 once there is a fixed kernel, also on hosts that do not have it (Wazuh issue 41593).'
export const kernelGapHost = `Kernel flaws can be missing on this host. ${kernelGapText} Keep its kernel up to date, or check it with another scanner.`

/** What to look at on a host of which Wazuh says nothing. */
export const whyNoData = ({ wazuh }: Pick<Host, 'wazuh'>) =>
  wazuh?.status === 'never-connected'
    ? 'Its agent has never connected: check that it is installed, that it runs, and that it reaches the Wazuh manager.'
    : wazuh && wazuh.status !== 'active'
      ? 'Its agent is not connected now.'
      : 'Check that its system is one for which Wazuh knows vulnerabilities, that the inventory (syscollector) is on in its agent, and whether it joined only lately.'
/** Why a host has no finding. */
export function nothingFound({ hadFindings, reported, noPrograms }: Pick<Host, 'hadFindings' | 'reported' | 'noPrograms'>) {
  if (hadFindings) return 'Every finding here is gone.'
  if (reported) return 'No scanner reports a finding here.'
  return noPrograms ? 'Wazuh has no list of the programs of this host, so nothing was checked.' : 'Wazuh reports no finding for this host, and does not say whether it checked it.'
}
