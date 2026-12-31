import type { Role, User } from '@/types'

/** What somebody can do. Which hosts that is about is the other question. */
export type Basic = 'reader' | 'analyst' | 'admin'
export const roles: [Basic, string][] = [
  ['reader', 'Reader'],
  ['analyst', 'Analyst'],
  ['admin', 'Administrator'],
]
export const hostChoices = [
  ['all', 'All hosts'],
  ['own', 'Own teams only'],
] as const

/** An account has both in one word. */
export const basicOf = (role: Role): Basic => (role === 'team-reader' ? 'reader' : role === 'team-analyst' ? 'analyst' : role)
export const isOwn = (role: Role) => role === 'team-reader' || role === 'team-analyst'
/** Administrators see all hosts: they say which hosts belong to whom. */
export const roleWith = (basic: Basic, own: boolean): Role => (basic === 'admin' || !own ? basic : `team-${basic}`)

export const roleOf = (user: User): Role => (user.admin ? 'admin' : user.edit ? 'analyst' : user.teamDecides ? 'team-analyst' : user.teamReader ? 'team-reader' : 'reader')
export function roleName(user: User) {
  const role = roleOf(user)
  return (roles.find(([id]) => id === basicOf(role))?.[1] ?? '') + (isOwn(role) ? ', own teams only' : '')
}
