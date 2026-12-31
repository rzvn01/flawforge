import { expect, test } from 'vitest'
import { compareTexts, passes, worth } from './order'

const sorted = (list: string[], down = false) => list.toSorted((a, b) => compareTexts(a, b, down))
test('sorts numbers, days, severities and versions by what they mean', () => {
  expect(sorted(['1,203', '98', '–', '7'])).toEqual(['7', '98', '1,203', '–'])
  expect(sorted(['1,203', '98', '–', '7'], true)).toEqual(['1,203', '98', '7', '–'])
  expect(sorted(['10 Jan 2027', '25 Dec 2026', '9 Jan 2027'])).toEqual(['25 Dec 2026', '9 Jan 2027', '10 Jan 2027'])
  expect(sorted(['High', 'Critical', 'Low', 'Medium'], true)).toEqual(['Critical', 'High', 'Medium', 'Low'])
  expect(sorted(['2.17.1', '2.9.0', '10.1'])).toEqual(['2.9.0', '2.17.1', '10.1'])
  expect(sorted(['2.17', '2.9', '9.8'])).toEqual(['2.9', '2.17', '9.8'])
  expect(sorted(['web-10', 'web-9', 'DB-1'])).toEqual(['DB-1', 'web-9', 'web-10'])
  expect([worth('24 of 40'), worth('55%'), worth('')]).toEqual([24, 55, ''])
})
test('filters by a part of the text and by chosen values', () => {
  const row = ['Google Chrome', '302']
  expect(passes(row, { 0: { text: 'chro' } })).toBe(true)
  expect(passes(row, { 0: { text: 'chro' }, 1: { text: '', only: ['96'] } })).toBe(false)
  expect(passes(row, {})).toBe(true)
})
