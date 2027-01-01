// "I take this one": who takes care of a CVE on some hosts. It is no decision, so no state and no deadline changes.
import { many, tr } from '@/lang'
import * as api from './api'
import { ask, notify, report, type Action } from './messages'
import { client, detailQuery, refreshAndTell, summaryQuery } from './queries'
import { inList } from './panels/cve/hostList'
import { countOf, listed } from './scanners'
import type { Address } from './address'
import type { CveRow, HeldBy, Summary, Taking } from './types'
import { num } from './words'

/** Images and apps are among them where there are some. */
const places = (n: number) => countOf(n, client.getQueryData(summaryQuery.queryKey)?.kinds)

/** Two letters for a small circle: "Dana Kim" is DK. */
export function initials(name: string) {
  const words = name.replace(/@.*/, '').split(/[\s._-]+/).filter(Boolean)
  const start = (word: string, most: number) => word.match(/./gu)?.slice(0, most).join('') ?? ''
  const [first = '?', ...others] = words
  const last = others.at(-1)
  return (last ? start(first, 1) + start(last, 1) : start(first, 2)).toUpperCase()
}

/** "You on 3, Dana Kim on 2", from the hosts themselves. Whoever has the most comes first, after the reader. */
export function whoText(hosts: { taken?: { actor: string; name: string } | null }[], me: string) {
  const count = new Map<string, { name: string; n: number }>()
  for (const { taken } of hosts) {
    if (!taken) continue
    const one = count.get(taken.actor) ?? { name: taken.name || taken.actor, n: 0 }
    count.set(taken.actor, { ...one, n: one.n + 1 })
  }
  const all = [...count].sort(([a, x], [b, y]) => Number(b === me) - Number(a === me) || y.n - x.n)
  return all.map(([actor, { name, n }]) => tr('{x1} on {n2}', { x1: actor === me ? tr('You') : name, n2: num(n) })).join(', ')
}
/** The same for a row of the list, which has the sums and the first names. */
export const heldText = ({ hosts, mine, names }: HeldBy) => (mine === hosts ? tr('Assigned to you on {mine}', { mine: places(mine) }) : tr('Assigned to {names} on {hosts}{x3}', { names: listed(names), hosts: places(hosts), x3: mine ? tr(', to you on {mine}', { mine: num(mine) }) : '' }))

/** Exactly what was taken goes back, not what the person had before. The server takes no more than 5,000 at once. */
const back = (cve: string, hosts: string[] = []): Action | undefined => (hosts.length && hosts.length <= 5000 ? { label: tr('Undo'), run: () => void giveBack(cve, hosts).catch(report) } : undefined)

/** Takes a CVE on some hosts, or on all. What a colleague has stays there, unless the person says so. */
export async function take(cve: string, hosts?: string[]) {
  const got = await api.take(cve, { hosts })
  if (!got.hosts && got.others) return takeOver(cve, got, hosts)
  if (!got.hosts) return notify(tr('It is already assigned to you'))
  await refreshAndTell(tr('{cve} assigned to you on {hosts}{x3}', { cve, hosts: places(got.hosts), x3: (got.others ? many(got.others, '. {n} stays with {names}', '. {n} stay with {names}', { names: listed(got.names) || tr('a colleague') }) : '') }), back(cve, got.taken))
}
async function takeOver(cve: string, { others, names }: Taking, hosts?: string[]) {
  const who = listed(names) || tr('a colleague')
  const yes = await ask({ title: tr('Reassign {cve}?', { cve }), text: tr('It is assigned to {who} on {others}. The change is recorded in the audit trail.', { who, others: places(others) }), ok: tr('Reassign to me') })
  if (!yes) return
  const got = await api.take(cve, { hosts, over: true })
  await refreshAndTell(tr('{cve} assigned to you on {hosts}', { cve, hosts: places(got.hosts) }))
}
export async function giveBack(cve: string, hosts?: string[]) {
  const got = await api.giveBack(cve, { hosts })
  await refreshAndTell(got.hosts ? tr('{cve} no longer assigned to you on {hosts}', { cve, hosts: places(got.hosts) }) : tr('Nothing of it is assigned to you any more'))
}

/** The hosts that a row of the list counts; nothing when these are all. */
async function hostsOf({ id, total, allHosts }: CveRow, at: Address, data: Summary) {
  if (total === allHosts) return undefined
  const cve = await client.query({ ...detailQuery(id, at), staleTime: 0 })
  return cve.hosts.filter((h) => inList(h, null, at, data, !!cve.kev)).map((h) => h.id)
}
/** One click in the list: the person takes it, or gives back what is theirs. */
export async function turnRow(row: CveRow, at: Address, data: Summary) {
  const hosts = await hostsOf(row, at, data)
  await (row.taken?.mine ? giveBack(row.id, hosts) : take(row.id, hosts))
}
