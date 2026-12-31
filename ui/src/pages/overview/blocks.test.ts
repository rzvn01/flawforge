import { expect, test } from 'vitest'
import { moved, packed, toBlocks, toText, usual } from './blocks'

test('an arrangement goes into a line and back', () => {
  expect(toText(toBlocks(usual))).toBe(usual)
  expect(toText(toBlocks('next:1 view=ab-1:3'))).toBe('next:1 view=ab-1:3')
  expect(toBlocks('-')).toEqual([])
  expect(toText([])).toBe('-')
})
test('nothing chosen, or nothing that this version knows, is the usual page', () => {
  expect(toText(toBlocks(''))).toBe(usual)
  expect(toText(toBlocks('later:2'))).toBe(usual)
  expect(toText(toBlocks('later:2 next:9 todo:1'))).toBe('todo:1')
})
test('a block moves to another place', () => {
  expect(toText(moved(toBlocks('figures:3 next:2 todo:1'), 2, 0))).toBe('todo:1 figures:3 next:2')
})
test('a narrower block fills the room that is left in a row', () => {
  const order = (columns: number, ...spans: number[]) => packed(spans.map((span, i) => ({ name: `view=${i}` as const, span })), columns).map(({ name }) => name.slice(5)).join('')
  expect(order(4, 4, 2, 1, 2, 1, 2)).toBe('012435')
  expect(order(3, 3, 2, 1, 2, 1, 3)).toBe('012345')
  expect(order(1, 1, 1, 1)).toBe('012')
  expect(order(3, 2, 2, 1)).toBe('021')
})
