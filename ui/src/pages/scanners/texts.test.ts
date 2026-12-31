import { expect, test } from 'vitest'
import { leavesText, noCveText } from './texts'

test('says before a file is sent as complete how many important findings can leave', () => {
  expect(leavesText([{}, { critical: 0 }])).toBe('')
  expect(leavesText([{ critical: 1 }])).toBe(' Up to 1 critical, known exploited or unrated finding can then leave the open ones without a proof: as gone with the new version, not as fixed. With an image, findings of its earlier versions can leave, too.')
  expect(leavesText([{ critical: 2 }, {}, { critical: 3 }])).toContain(' Up to 5 critical, known exploited or unrated findings can then leave')
})

test('says how many entries without a CVE number a report left out, and what they are called', () => {
  expect(noCveText()).toBe('')
  expect(noCveText(0, ['GHSA-aaaa-bbbb-cccc'])).toBe('')
  expect(noCveText(1, ['GHSA-aaaa-bbbb-cccc'])).toBe('1 entry has no CVE number and is left out. It is called: GHSA-aaaa-bbbb-cccc.')
  expect(noCveText(1200, ['GHSA-aaaa-bbbb-cccc', 'check 19506'])).toBe('1,200 entries have no CVE number and are left out. They are called: GHSA-aaaa-bbbb-cccc, check 19506.')
  // A report keeps 20 names. More entries than that can have other names.
  const many = Array.from({ length: 20 }, (_, i) => 'GHSA-' + i)
  expect(noCveText(30, many)).toBe(`30 entries have no CVE number and are left out. The first 20 names: ${many.join(', ')}.`)
  // Nothing is made up for a report that was read before the names were kept.
  expect(noCveText(3)).toBe('3 entries have no CVE number and are left out. What they are called is not known: the report gives no name, or it was read before FlawForge kept the names.')
})
