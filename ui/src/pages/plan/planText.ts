import { many, tr } from '@/lang'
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
    return [critical ? tr('the business-critical {kinds}', { kinds: tr(kind + 's') }) : tr('the {kinds}', { kinds: tr(kind + 's') }), group && tr('in {group}', { group: plain(group) }), team && (team === 'none' ? tr('without an owner team') : tr('of {x1}', { x1: plain(owners.find((o) => o.id === team)?.name ?? team) })), window && tr('with the window {window}', { window: plain(window) }), system && tr('with {system}', { system: plain(system) })].filter(Boolean).join(' ')
  const them = tr('the {kinds}', { kinds: tr(kind + 's') })
  if (group) return tr('{them} in {group}', { them, group: plain(group) })
  if (team === 'none') return tr('{them} without an owner team', { them })
  if (team) return tr('{them} of {x2}', { them, x2: plain(owners.find((o) => o.id === team)?.name ?? team) })
  if (critical) return tr('the business-critical {kinds}', { kinds: tr(kind + 's') })
  if (window) return tr('{them} with the window {window}', { them, window: plain(window) })
  if (system) return tr('{them} with {system}', { them, system: plain(system) })
  return tr('all {kinds}', { kinds: tr(kind + 's') })
}

/** The list of hosts with what the plan is limited to, so that a number and the list behind it agree. */
export const hostsOfPlan = ({ kind, versions, group, team, window, system, critical }: Params): Params => ({ kind, versions, group, team, window, system, context: critical === 'yes' ? 'critical' : undefined })
/** A version as people write it: packages of Red Hat have a number in front, which is 0 for most. */
export const shortVersion = (version: string) => version.replace(/^0:/, '')
/** "26.02 (120), 23.01 (85) and 3 more": the installed versions, with their hosts. */
export function versionsText(step: Pick<PlanStep, 'versions' | 'unversioned' | 'unsynced'>, most = Infinity) {
  const { versions = [], unsynced = 0 } = step
  if (!versions.length) return unsynced ? tr('Not synced yet') : tr('Not known')
  const all = [...versions.map((v) => `${shortVersion(v.version)} (${num(v.hosts)})`), ...withoutVersion(step)]
  return all.slice(0, most).join(', ') + (all.length > most ? ' ' + tr('and {x1} more', { x1: num(all.length - most) }) : '')
}
/** The hosts without a version, and why there is none. */
export const withoutVersion = ({ unversioned = 0, unsynced = 0 }: Pick<PlanStep, 'unversioned' | 'unsynced'>) => [
  ...(unsynced ? [tr('not synced yet ({unsynced})', { unsynced: num(unsynced) })] : []),
  ...(unversioned > unsynced ? [tr('not known ({x1})', { x1: num(unversioned - unsynced) })] : []),
]

/** "1 to 3 and 5": the numbers of steps in few words. */
export function stepNumbers(numbers: number[]) {
  const runs: [number, number][] = []
  for (const n of numbers) {
    const last = runs.at(-1)
    if (last && last[1] === n - 1) last[1] = n
    else runs.push([n, n])
  }
  const texts = runs.flatMap(([from, to]) => (to === from + 1 ? [String(from), String(to)] : [from === to ? String(from) : tr('{from} to {to}', { from, to })]))
  return texts.length > 1 ? tr('{x1} and {x2}', { x1: texts.slice(0, -1).join(', '), x2: texts.at(-1) }) : (texts[0] ?? '')
}

/** Says when the plan stops before what was asked for. */
export function shortfall({ kind, all, possible, steps, updates }: Pick<Plan, 'kind' | 'all' | 'possible' | 'steps' | 'updates'>, take: string) {
  const goal = take.endsWith('%') ? parseInt(take) : 0
  if (!goal) return steps.length && steps.length < Number(take) ? tr('No other update with a known version helps here.') : ''
  if (!all.critical) return tr('These {kinds} have no open critical findings. Choose a number of updates instead of a share.', { kinds: tr(kind + 's') })
  const gone = steps.at(-1)?.after.critical ?? 0
  if (gone * 100 >= goal * all.critical) return ''
  if (possible.critical * 100 < goal * all.critical) return tr('{goal}% cannot be reached: all known updates together remove {critical} of the critical findings.', { goal, critical: share(possible.critical, all.critical) })
  return many(updates - steps.length, 'A plan has at most 50 updates, and they do not reach {goal}%. {n} more update would help.', 'A plan has at most 50 updates, and they do not reach {goal}%. {n} more updates would help.', { goal })
}

const parts = (t: Tally) => [t.critical && tr('{critical} critical', { critical: num(t.critical) }), t.exploited && tr('{exploited} known exploited', { exploited: num(t.exploited) }), t.late && tr('{late} past due', { late: num(t.late) })].filter(Boolean).join(', ')
const removes = (t: Tally) => plural(t.findings, 'finding') + (parts(t) && ': ' + parts(t))
/** A host gets the update; an image or an app is built again with it. */
function install(step: PlanStep, kind: AssetKind) {
  const releases = releasesOf(step)
  const [first] = releases
  if (!first) return []
  const host = kind === 'host'
  if (releases.every((r) => r.version === first.version)) return [host ? tr('Install version {version} or newer', { version: plain(first.version) }) : tr('Build again with version {version} or newer', { version: plain(first.version) })]
  return [host ? tr('Install at least:') : tr('Build again with at least:'), ...releases.map((r) => '- ' + plain(r.version) + (r.os === 'Unknown' ? '' : ' ' + tr('on {os}', { os: plain(r.os) })))]
}

/** One step with its hosts, for a ticket. */
export const stepText = (step: PlanStep, hosts: StepHost[], kind: AssetKind = 'host') =>
  [
    tr(kind === 'host' ? 'Update {name} on {hosts}' : 'Update {name} in {hosts}', { name: plain(step.name), hosts: plural(step.hosts, kind) }),
    '',
    ...install(step, kind),
    ...(step.packages ? [tr('Packages: {x1}', { x1: step.packages.map(plain).join(', ') })] : []),
    tr('This removes {step}', { step: removes(step) }),
    '',
    kindNames[kind][1] + ':',
    ...hosts.map((h) => '- ' + plain(h.name) + (h.used?.length ? tr(', runs in {x1}', { x1: h.used.map(plain).join(', ') }) : '') + (h.context?.window ? tr(' (window: {window})', { window: windowText(h.context) }) : '')),
  ].join('\n')

/** The first hosts of a step by name, and how many more. The text of one step has them all. */
const hostLine = ({ first, hosts }: PlanStep, kind: AssetKind) => (first.length ? [`   ${kindNames[kind][1]}: ${first.map(plain).join(', ')}${hosts > first.length ? ' ' + tr('and {x1} more', { x1: num(hosts - first.length) }) : ''}`] : [])

/** The whole plan in some lines, for a ticket. */
export function planText(plan: Plan, scope: string, today: string, address?: string) {
  const { kind, steps, all, noFix, windows } = plan
  const gone = steps.at(-1)?.after
  const what = gone && tr('{critical} of {critical2} critical and {exploited} of {exploited4} known exploited findings', { critical: num(gone.critical), critical2: num(all.critical), exploited: num(gone.exploited), exploited4: num(all.exploited) })
  return [
    tr('Updates for {scope}, {today}', { scope, today: shortDate(today) }),
    what ? many(steps.length, '{n} update removes {what}', '{n} updates remove {what}', { what }) : tr('No update helps here'),
    ...steps.flatMap((s, i) => ['', `${i + 1}. ` + tr(kind === 'host' ? '{name} on {hosts}' : '{name} in {hosts}', { name: plain(s.name), hosts: plural(s.hosts, kind) }), ...install(s, kind).map((line) => '   ' + line), '   ' + tr('Removes {s}', { s: removes(s) }), ...hostLine(s, kind)]),
    ...(address && steps.length ? ['', tr('All {kinds} of each step: {address}', { kinds: tr(kind + 's'), address })] : []),
    ...(windows.length ? ['', tr('Maintenance windows:')] : []),
    ...windows.map((w) => `- ${w.day ? shortDate(w.day) : tr('No window')}: ${many(w.steps.length, 'step {steps}', 'steps {steps}', { steps: stepNumbers(w.steps.map((s) => s.n)) })}, ${plural(w.hosts, kind)}`),
    ...(noFix.findings ? ['', tr(kind === 'host' ? 'No known version fixes {noFix} on {hosts}' : 'No known version fixes {noFix} in {hosts}', { noFix: removes(noFix), hosts: plural(noFix.hosts, kind) })] : []),
  ].join('\n')
}
