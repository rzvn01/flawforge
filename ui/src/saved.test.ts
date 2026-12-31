import { expect, it } from 'vitest'
import { savedText } from './decisions'

it('says how many decisions were saved, and how many were there already', () => {
  expect(savedText({ ids: ['1', '2'], waiting: false }, ' on web-1')).toBe('2 decisions saved on web-1')
  expect(savedText({ ids: ['1'], waiting: true, unchanged: 1 })).toBe('1 decision sent for approval, 1 was there already')
  expect(savedText({ ids: ['1', '2'], waiting: false, unchanged: 1200 }, ' for curl')).toBe('2 decisions saved for curl, 1,200 were there already')
  expect(savedText({ ids: [], waiting: false, unchanged: 1 })).toBe('Nothing changed: the same decision is there already')
  expect(savedText({ ids: [], waiting: true, unchanged: 3 }, ' on web-1')).toBe('Nothing changed: the same decisions are there already')
})
