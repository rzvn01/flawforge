import { expect, it } from 'vitest'
import { heldText, initials, whoText } from './taken'

it('makes two letters of a name', () => {
  expect(['Dana Kim', 'Ana Maria Pop', 'demo', 'ana.pop@example.org', 'Ö', ''].map(initials)).toEqual(['DK', 'AP', 'DE', 'AP', 'Ö', '?'])
})
it('says who has how much, the reader first', () => {
  const by = (actor: string, name = '') => ({ taken: { actor, name } })
  expect(whoText([{}, { taken: null }], 'me')).toBe('')
  expect(whoText([by('d', 'Dana'), by('d', 'Dana'), by('me', 'Ada'), {}], 'me')).toBe('You on 1, Dana on 2')
  expect(whoText([by('local:x')], 'me')).toBe('local:x on 1')
})
it('says it for a row of the list', () => {
  expect(heldText({ hosts: 2, mine: 2, names: ['Ada'] })).toBe('Assigned to you on 2 hosts')
  expect(heldText({ hosts: 3, mine: 0, names: ['Dana'] })).toBe('Assigned to Dana on 3 hosts')
  expect(heldText({ hosts: 3, mine: 1, names: ['Dana', 'Ada'] })).toBe('Assigned to Dana and Ada on 3 hosts, to you on 1')
})
