import { describe, expect, it } from 'vitest'
import type { Role, User } from '@/types'
import { basicOf, isOwn, roleName, roleOf, roleWith } from './roles'

describe('three roles, for all hosts or for those of the own teams', () => {
  it('takes each word apart and puts it together again', () => {
    for (const role of ['reader', 'analyst', 'admin', 'team-reader', 'team-analyst'] as Role[]) expect(roleWith(basicOf(role), isOwn(role))).toBe(role)
  })
  it('never limits an administrator', () => expect(roleWith('admin', true)).toBe('admin'))
  it('names a person', () => {
    const user = { name: 'x', actor: 'x', edit: false, admin: false } as User
    expect([roleName(user), roleName({ ...user, teamReader: true }), roleName({ ...user, teamReader: true, teamDecides: true }), roleOf({ ...user, edit: true, admin: true })]).toEqual(['Reader', 'Reader, own teams only', 'Analyst, own teams only', 'admin'])
  })
})
