import { expect, it } from 'vitest'
import { noFixText, workText } from './noFix'

it('says how much of the open work an update can do, and why not the rest', () => {
  expect(workText({ open: 0, fixable: 0, noFix: {} })).toBe('')
  expect(workText({ open: 3, fixable: 3, noFix: {} })).toBe('Updates can remove every open finding.')
  expect(workText({ open: 1000, fixable: 600, noFix: { unexplained: 400 } })).toBe('Updates can remove 600 of 1,000 open findings (60%). No update removes the other 400.')
  expect(workText({ open: 10, fixable: 5, noFix: { 'will-not-fix': 1, 'not-yet': 3, unexplained: 1 } })).toBe(
    'Updates can remove 5 of 10 open findings (50%). No update removes the other 5, among them 3 not fixed yet and 1 that the vendor will not fix.',
  )
})
it('names the reason instead of a version', () => {
  expect(noFixText()).toBe('Not known')
  expect(noFixText('unexplained')).toBe('Not known')
  expect(noFixText('deferred')).toBe('Fix deferred')
})
