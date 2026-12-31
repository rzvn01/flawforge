import { expect, it } from 'vitest'
import { unreadText } from './Configuration'

it('says how many hosts are missing among the checks', () => {
  expect(unreadText({})).toBe('')
  expect(unreadText({ unread: 1 })).toBe(' 1 host could not be read this time: 1 with its earlier results here. The log says why.')
  expect(unreadText({ unread: 3, unknown: 1 })).toBe(' 3 hosts could not be read this time: 2 with their earlier results here, 1 not in this list. The log says why.')
})
