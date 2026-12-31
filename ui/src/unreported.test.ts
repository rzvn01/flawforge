import { expect, it } from 'vitest'
import { whyName, whyTitle } from './unreported'

it('names the reason that a list is narrowed to, and not always the same one', () => {
  expect(whyName('too-much-gone')).toBe('Gone all at once')
  expect(whyName('only-while-signed-in')).toBe('Program not in the list')
  expect(whyName('same-build')).toBe('The image is the same')
  expect(whyName('something-new')).toBe('No longer reported')
  expect(whyTitle('only-while-signed-in')).toBe('Program not in the list')
  expect(whyTitle('same-build')).toBe('No longer reported')
  expect(whyTitle()).toBe('No longer reported')
})
