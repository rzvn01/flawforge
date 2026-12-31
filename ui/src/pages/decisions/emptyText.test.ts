import { expect, it } from 'vitest'
import { emptyText } from './emptyText'

it('says why a decision covers nothing', () => {
  expect(emptyText({ fixed: 2 })).toBe('Fixed on 2 hosts')
  expect(emptyText({ fixed: 1, gone: 1 })).toBe('Fixed on 1 host and 1 host no longer in the inventory')
  expect(emptyText({ replaced: 1 })).toBe('1 image replaced by another version')
  expect(emptyText({ missing: 1, unsure: true })).toBe('No longer found on 1 host, without a recorded fix. Not sure: not all scanners or reports can be read now')
  expect(emptyText({ rule: true })).toBe('Nothing in its scope has it now')
  expect(emptyText({})).toBe('It has no hosts')
})
