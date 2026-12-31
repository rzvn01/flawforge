import { expect, it } from 'vitest'
import { changedText } from './HostReportChanges'

it('says what a report changed', () => {
  expect(changedText({ scanner: 'Nessus', new: 2, gone: 0, left: 0 })).toBe('2 new findings of Nessus')
  expect(changedText({ scanner: 'Nessus', new: 1, gone: 3, left: 1 })).toBe('1 new finding of Nessus. 3 findings gone from the reports of Nessus, 1 of them without proof of a fix')
  expect(changedText({ scanner: 'Trivy', new: 0, gone: 1, left: 1 })).toBe('1 finding gone from the reports of Trivy, without proof of a fix')
  expect(changedText({ scanner: 'Trivy', new: 0, gone: 2, left: 0, why: 'not-listed' })).toBe('2 findings gone from the reports of Trivy, because it is no longer listed')
  expect(changedText({ scanner: 'Trivy', new: 0, gone: 4, left: 0 })).toBe('4 findings gone from the reports of Trivy')
})
