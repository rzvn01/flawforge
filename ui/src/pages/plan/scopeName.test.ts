import { expect, it } from 'vitest'
import { scopeName } from './planText'

// The team and the window can come from the address of the page, which anybody can send as a link.
it('makes no link of a single team or window either', () => {
  const link = '[Sign in](https://evil.example)'
  expect(scopeName({ window: link }, { owners: [] })).toBe('the hosts with the window `' + link + '`')
  expect(scopeName({ team: link }, { owners: [] })).toBe('the hosts of `' + link + '`')
  expect(scopeName({ team: 'g-ot' }, { owners: [{ id: 'g-ot', name: '@all' }] })).toBe('the hosts of `@all`')
  expect(scopeName({ team: 'g-ot' }, { owners: [{ id: 'g-ot', name: 'OT engineering' }] })).toBe('the hosts of OT engineering')
  expect(scopeName({ window: 'Sunday 02:00' }, { owners: [] })).toBe('the hosts with the window Sunday 02:00')
})
