import { expect, it } from 'vitest'
import { changeName, reasonOf, whyText } from './changes'
import { leftText } from './pages/scanners/texts'

it('never calls something fixed that nothing proves a fix of', () => {
  expect(changeName({ kind: 'fixed' })).toBe('Fixed')
  expect(changeName({ kind: 'restored' })).toBe('Open again')
  expect(changeName({ kind: 'unreported', why: 'same-build' })).toBe('No longer reported')
  expect(changeName({ kind: 'unreported', why: 'new-version' })).toBe('Gone with the new version')
  expect(changeName({ kind: 'unreported', why: 'from a later version' })).toBe('No longer reported')
  expect(changeName({ kind: 'found-again' })).toBe('Not counted as fixed')
  expect(reasonOf({ kind: 'found-again' })).toBe('found again later')
  expect(changeName({ kind: 'no-record' })).toBe('Not counted as fixed')
  expect(reasonOf({ kind: 'no-record' })).toBe('no record of what was seen')
  expect(reasonOf({ kind: 'unreported', why: 'same-build' })).toBe('the image is the same')
  expect(reasonOf({ kind: 'fixed' })).toBe('')
  expect(whyText('same-build')).toBe('the image is the same')
  expect(leftText({ gone: 23, left: 23, ignored: 23 })).toBe('All of them are no longer reported, but nothing proves a fix, so they do not count as fixed. The scanner was told to leave out 23 CVEs.')
  expect(leftText({ gone: 5, left: 1 })).toBe('1 of 5 is no longer reported, but nothing proves a fix, so it does not count as fixed.')
  expect(leftText({ gone: 5 })).toBe('')
})
