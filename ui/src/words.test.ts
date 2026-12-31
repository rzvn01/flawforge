import { expect, it } from 'vitest'
import { knowPeople, personOf, savedBy, share } from './words'

it('shows the account of FlawForge beside a name that says something else', () => {
  expect(personOf({ name: 'Elena Analyst', actor: 'local:helper' })).toBe('Elena Analyst (helper)')
  expect(personOf({ name: 'Elena', actor: 'local:elena' })).toBe('Elena')
  expect(personOf({ name: 'Elena Analyst', actor: '1111-2222' })).toBe('Elena Analyst')
  expect(personOf({ actor: 'local:helper' })).toBe('helper')
})
it('says when an approval can be one of the same person', () => {
  const at = '2026-12-22T10:00:00.000Z'
  expect(savedBy({ name: 'Ana', actor: 'local:ana', at, approval: { name: 'Ana', actor: '1-2', at, same: true } })).toMatch(/Both accounts have the same name or mail address$/)
  expect(savedBy({ name: 'Ana', actor: 'local:ana', at, samePerson: true })).toMatch(/This account has your name$/)
})
it('writes a share like the mails and the files', () => {
  // The server has the same rows: internal/notify/message_test.go.
  const rows: [part: number, whole: number, text: string][] = [[0, 3, '0%'], [3, 3, '100%'], [1, 300, '<1%'], [1, 100, '1%'], [249, 250, '>99%'], [99, 100, '99%'], [5, 8, '63%'], [1, 8, '13%'], [3, 200, '2%'], [23, 40, '58%'], [2, 3, '67%']]
  expect(rows.map(([part, whole]) => share(part, whole))).toEqual(rows.map(([, , text]) => text))
})
it('says who saved and who approved a decision, and when', () => {
  const at = '2026-12-22T10:00:00.000Z'
  expect(savedBy({ name: 'Ana', actor: 'local:ana', at, approval: { name: 'Ana', actor: 'local:helper', at } })).toMatch(/^saved by Ana, 22 Dec 2026, .*, approved by Ana \(helper\), 22 Dec 2026, /)
})

it('names people of a single sign-on by the username', () => {
  knowPeople({ '1111-2222': 'elena@example.org' })
  const elena = { name: 'Elena Analyst', actor: '1111-2222', at: '2026-12-25T10:00:00Z' }
  expect([personOf(elena), personOf(elena, true), personOf({ actor: '1111-2222' }), personOf({ name: 'Other', actor: '3333' })]).toEqual(['Elena Analyst (elena)', 'Elena Analyst (elena@example.org)', 'elena', 'Other'])
  expect(savedBy(elena)).toContain('saved by Elena Analyst (elena@example.org), ')
  // Only an administrator sees the domain: a username can be the mail address of a person.
  knowPeople({ '1111-2222': 'elena' }, false)
  const local = { name: 'Ion', actor: 'local:ion@example.org', at: elena.at }
  expect([personOf(elena, true), personOf(local, true), savedBy(local)].join(' ')).not.toContain('@')
  expect(personOf(local, true)).toBe('Ion')
  knowPeople()
})
