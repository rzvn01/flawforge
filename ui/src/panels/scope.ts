// Which hosts a decision for many hosts is for: a group, an operating system or all of them, and up to which severity.
import type { CveHost } from '@/types'
import { severityOf } from '@/words'

export interface Scope {
  scope: 'image' | 'group' | 'os' | 'all'
  value: string
  severity: string
}
const placeOf = (h: CveHost, scope: Exclude<Scope['scope'], 'all'>) => (scope === 'image' ? h.image?.name : h[scope])
/** The groups or systems on this CVE with their host counts, the largest first. */
export function valuesFor(hosts: CveHost[], scope: Scope['scope']): [string, number][] {
  if (scope === 'all') return [['*', hosts.length]]
  const counts = new Map<string, number>()
  for (const h of hosts) {
    const name = placeOf(h, scope)
    if (name && name !== 'Unknown') counts.set(name, (counts.get(name) ?? 0) + 1)
  }
  return [...counts].sort((a, b) => b[1] - a[1])
}
/** Another scope starts with the wanted group, or with its largest one, and covers every severity. */
export function scopeFor(hosts: CveHost[], scope: Scope['scope'], wanted?: string): Scope {
  const values = valuesFor(hosts, scope)
  return { scope, value: (values.find(([name]) => name === wanted) ?? values[0])?.[0] ?? '', severity: 'all' }
}
export const matching = (hosts: CveHost[], { scope, value }: Scope) => hosts.filter((h) => scope === 'all' || placeOf(h, scope) === value)
/** "Up to High only" leaves the higher ones in review, and those without a severity: they can turn out to be of any. Up to the highest one present is the same as all of them. */
export function severitiesUpTo(hosts: CveHost[]) {
  const present = [...new Set(hosts.map((h) => severityOf(h)))].sort((a, b) => b - a)
  return present.slice(1).map((severity) => ({ severity, n: hosts.filter((h) => severityOf(h) <= severity && (severityOf(h) > 0 || severity === 0)).length }))
}
/** The default owner team that all these hosts share, when there is one. */
export function sharedTeam(hosts: CveHost[]) {
  const [team, ...others] = new Set(hosts.map((h) => h.team ?? ''))
  return others.length ? undefined : team || undefined
}
