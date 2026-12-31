import { describe, expect, it } from 'vitest'
import { isClosed, isClosedBlock, sightOf } from './closed'

describe('what a team reader does not get', () => {
  const [team, reader] = [{ teamReader: true, groups: ['b', 'a'] }, { groups: ['a'] }]
  it('leaves out pages about all hosts, for this role only', () => {
    for (const page of ['Scanners', 'Tickets', 'Dashboard', 'Fixes', 'Evidence', 'Settings', 'Many'] as const) {
      expect(isClosed(team, page)).toBe(true)
      expect(isClosed(reader, page)).toBe(false)
    }
    for (const page of ['Overview', 'Vulnerabilities', 'Hosts', 'Plan', 'Exceptions', 'Teams', 'About', 'Profile'] as const) expect(isClosed(team, page)).toBe(false)
  })
  it('leaves out blocks of Overview', () => {
    expect(isClosedBlock(team, 'trend')).toBe(true)
    expect(isClosedBlock(team, 'view=trend')).toBe(false)
    expect(isClosedBlock(reader, 'trend')).toBe(false)
  })
  it('notices when somebody sees other hosts, and nothing else', () => {
    expect(sightOf(team)).toBe(sightOf({ teamReader: true, groups: ['a', 'b'] }))
    expect(sightOf(team)).not.toBe(sightOf({ teamReader: true, groups: ['a'] }))
    expect(sightOf(team)).not.toBe(sightOf(reader))
    expect(sightOf(reader)).toBe(sightOf({ groups: [] }))
  })
})
