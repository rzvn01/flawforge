import type { Params } from '@/address'
import { releasesOf } from '@/parts/cells'
import { kindNames } from '@/scanners'
import type { AssetKind, Plan, PlanStep, StepHost, Summary, Tally } from '@/types'
import { num, plural, share, shortDate, windowText } from '@/words'

/** A plan has at most so many updates. */
export const mostSteps = 50
/** How many updates: "5", "75%" for as many as it takes, or all of them, which anything else in an old link counts as. */
export function takeOf({ take = '' }: Params) {
  const [, n, percent] = /^([1-9]\d{0,2})(%?)$/.exec(take) ?? []
  return Number(n) <= (percent ? 100 : mostSteps) ? take : 'all'
}
/** What the server is asked for. The step that is open is not part of it. */
export const planParams = (params: Params): Record<string, string> => ({
  ...Object.fromEntries(['kind', 'versions', 'group', 'team', 'critical', 'window', 'host', 'system', 'first'].flatMap((name) => (params[name] ? [[name, params[name]]] : []))),
  take: takeOf(params),
})

/** The same with what the list is narrowed to: a search, one kind of updates, and one kind of findings. */
export const listParams = (params: Params): Record<string, string> => ({
  ...planParams(params),
  ...(params.q && { find: params.q }),
  ...(params.risk && { risk: params.risk }),
  ...((params.of === 'programs' || params.of === 'systems') && { of: params.of }),
})

/**
 * Scanners chose these names. In a ticket they stay names: one line in the usual direction, no links and tags, no @all and
 * no @group/team. One that a ticket system could read as more than a name becomes code, and nothing in it is invisible:
 * people paste names into a shell or a search. See internal/foreign/foreign.go.
 */
export const plain = (name: string) => {
  const line = name.replace(/[\p{Cc}\u2028\u2029]/gu, ' ').replace(/\p{Bidi_Control}/gu, '')
  const risky = /(?<![\p{L}\p{N}_])@|\]\(|\]\[|\]:|:\/\/|\bwww\.|<[\p{L}/!?]|`/iu.test(line)
  return risky ? '`' + line.replaceAll('`', "'").replace(/<(?=[\p{L}/!?])/gu, '< ') + '`' : line
}

/** The hosts of the plan, for the first line of a ticket. */
export function scopeName({ group, team, critical, window, system }: Params, { owners }: Pick<Summary, 'owners'>, kind: AssetKind = 'host') {
  // The page sets one of them; an address can have several, and then all of them count.
  if ([group, team, critical, window, system].filter(Boolean).length > 1)
    return [`the ${critical ? 'business-critical ' : ''}${kind}s`, group && `in ${plain(group)}`, team && (team === 'none' ? 'without an owner team' : `of ${plain(owners.find((o) => o.id === team)?.name ?? team)}`), window && `with the window ${plain(window)}`, system && `with ${plain(system)}`].filter(Boolean).join(' ')
  const them = `the ${kind}s`
  if (group) return `${them} in ${plain(group)}`
  if (team === 'none') return them + ' without an owner team'
  if (team) return `${them} of ${plain(owners.find((o) => o.id === team)?.name ?? team)}`
  if (critical) return `the business-critical ${kind}s`
  if (window) return `${them} with the window ${plain(window)}`
  if (system) return `${them} with ${plain(system)}`
  return `all ${kind}s`
}

/** The list of hosts with what the plan is limited to, so that a number and the list behind it agree. */
export const hostsOfPlan = ({ kind, versions, group, team, window, system, critical }: Params): Params => ({ kind, versions, group, team, window, system, context: critical === 'yes' ? 'critical' : undefined })
/** A version as people write it: packages of Red Hat have a number in front, which is 0 for most. */
export const shortVersion = (version: string) => version.replace(/^0:/, '')
/** "26.02 (120), 23.01 (85) and 3 more": the installed versions, with their hosts. */
export function versionsText(step: Pick<PlanStep, 'versions' | 'unversioned' | 'unsynced'>, most = Infinity) {
  const { versions = [], unsynced = 0 } = step
  if (!versions.length) return unsynced ? 'Not synced yet' : 'Not known'
  const all = [...versions.map((v) => `${shortVersion(v.version)} (${num(v.hosts)})`), ...withoutVersion(step)]
  return all.slice(0, most).join(', ') + (all.length > most ? ` and ${num(all.length - most)} more` : '')
}
/** The hosts without a version, and why there is none. */
export const withoutVersion = ({ unversioned = 0, unsynced = 0 }: Pick<PlanStep, 'unversioned' | 'unsynced'>) => [
  ...(unsynced ? [`not synced yet (${num(unsynced)})`] : []),
  ...(unversioned > unsynced ? [`not known (${num(unversioned - unsynced)})`] : []),
]

/** "1 to 3 and 5": the numbers of steps in few words. */
export function stepNumbers(numbers: number[]) {
  const runs: [number, number][] = []
  for (const n of numbers) {
    const last = runs.at(-1)
    if (last && last[1] === n - 1) last[1] = n
    else runs.push([n, n])
  }
  const texts = runs.flatMap(([from, to]) => (to === from + 1 ? [String(from), String(to)] : [from === to ? String(from) : `${from} to ${to}`]))
  return texts.length > 1 ? `${texts.slice(0, -1).join(', ')} and ${texts.at(-1)}` : (texts[0] ?? '')
}

/** Says when the plan stops before what was asked for. */
export function shortfall({ kind, all, possible, steps, updates }: Pick<Plan, 'kind' | 'all' | 'possible' | 'steps' | 'updates'>, take: string) {
  const goal = take.endsWith('%') ? parseInt(take) : 0
  if (!goal) return steps.length && steps.length < Number(take) ? 'No other update with a known version helps here.' : ''
  if (!all.critical) return `These ${kind}s have no open critical findings. Choose a number of updates instead of a share.`
  const gone = steps.at(-1)?.after.critical ?? 0
  if (gone * 100 >= goal * all.critical) return ''
  if (possible.critical * 100 < goal * all.critical) return `${goal}% cannot be reached: all known updates together remove ${share(possible.critical, all.critical)} of the critical findings.`
  return `A plan has at most 50 updates, and they do not reach ${goal}%. ${plural(updates - steps.length, 'more update')} would help.`
}

const parts = (t: Tally) => [t.critical && num(t.critical) + ' critical', t.exploited && num(t.exploited) + ' known exploited', t.late && num(t.late) + ' past due'].filter(Boolean).join(', ')
const removes = (t: Tally) => plural(t.findings, 'finding') + (parts(t) && ': ' + parts(t))
/** A host gets the update; an image or an app is built again with it. */
function install(step: PlanStep, kind: AssetKind) {
  const releases = releasesOf(step)
  const [first] = releases
  if (!first) return []
  const verb = kind === 'host' ? 'Install' : 'Build again with'
  if (releases.every((r) => r.version === first.version)) return [`${verb} version ${plain(first.version)} or newer`]
  return [verb + ' at least:', ...releases.map((r) => '- ' + plain(r.version) + (r.os === 'Unknown' ? '' : ' on ' + plain(r.os)))]
}

/** One step with its hosts, for a ticket. */
export const stepText = (step: PlanStep, hosts: StepHost[], kind: AssetKind = 'host') =>
  [
    `Update ${plain(step.name)} ${kind === 'host' ? 'on' : 'in'} ${plural(step.hosts, kind)}`,
    '',
    ...install(step, kind),
    ...(step.packages ? ['Packages: ' + step.packages.map(plain).join(', ')] : []),
    `This removes ${removes(step)}`,
    '',
    kindNames[kind][1] + ':',
    ...hosts.map((h) => '- ' + plain(h.name) + (h.used?.length ? `, runs in ${h.used.map(plain).join(', ')}` : '') + (h.context?.window ? ` (window: ${windowText(h.context)})` : '')),
  ].join('\n')

/** The first hosts of a step by name, and how many more. The text of one step has them all. */
const hostLine = ({ first, hosts }: PlanStep, kind: AssetKind) => (first.length ? [`   ${kindNames[kind][1]}: ${first.map(plain).join(', ')}${hosts > first.length ? ` and ${num(hosts - first.length)} more` : ''}`] : [])

/** The whole plan in some lines, for a ticket. */
export function planText(plan: Plan, scope: string, today: string, address?: string) {
  const { kind, steps, all, noFix, windows } = plan
  const on = kind === 'host' ? 'on' : 'in'
  const gone = steps.at(-1)?.after
  const what = gone && `${num(gone.critical)} of ${num(all.critical)} critical and ${num(gone.exploited)} of ${num(all.exploited)} known exploited findings`
  return [
    `Updates for ${scope}, ${shortDate(today)}`,
    what ? `${plural(steps.length, 'update')} remove${steps.length === 1 ? 's' : ''} ${what}` : 'No update helps here',
    ...steps.flatMap((s, i) => ['', `${i + 1}. ${plain(s.name)} ${on} ${plural(s.hosts, kind)}`, ...install(s, kind).map((line) => '   ' + line), `   Removes ${removes(s)}`, ...hostLine(s, kind)]),
    ...(address && steps.length ? ['', `All ${kind}s of each step: ${address}`] : []),
    ...(windows.length ? ['', 'Maintenance windows:'] : []),
    ...windows.map((w) => `- ${w.day ? shortDate(w.day) : 'No window'}: ${w.steps.length === 1 ? 'step' : 'steps'} ${stepNumbers(w.steps.map((s) => s.n))}, ${plural(w.hosts, kind)}`),
    ...(noFix.findings ? ['', `No known version fixes ${removes(noFix)} ${on} ${plural(noFix.hosts, kind)}`] : []),
  ].join('\n')
}
