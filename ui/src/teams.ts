import type { HostRule } from './types'

/** The rules after some hosts were given to a team, or with no team taken out of it. A rule for one name stands first, because the first that fits decides. */
export function assign(rules: HostRule[], hosts: string[], team: string): HostRule[] {
  const names = new Set(hosts)
  const rest = rules.filter((r) => !names.has(r.match))
  return team ? [...hosts.map((match) => ({ match, team })), ...rest] : rest
}
