import { describe, expect, it } from 'vitest'
import { cameBack, endText, isGone, leftFilters, leftWords, longestDays, manyFile, shareText, usualChoice } from './many'

describe('one decision for many findings', () => {
  it('lasts 90 days at most, 30 with High, and never longer than the settings allow', () => {
    expect([longestDays({ severity: 'medium' }, 365), longestDays({ severity: 'high' }, 365), longestDays({ severity: 'low' }, 14)]).toEqual([90, 30, 14])
  })
  it('starts with Medium', () => {
    expect(usualChoice({ package: 'openssl' })).toEqual({ package: 'openssl', severity: 'medium' })
    expect(usualChoice({ severity: 'low' }).severity).toBe('low')
  })
  it('names the file by its choice, without what is empty', () => {
    expect(manyFile({ noFix: true, severity: 'low', group: '', kind: 'image' })).toEqual({ noFix: 'true', severity: 'low', kind: 'image' })
    expect(manyFile({ package: 'a&b', severity: 'high' })).toEqual({ package: 'a&b', severity: 'high' })
  })
  it('links what was left out only where the list shows just that', () => {
    expect(leftFilters('critical', { package: 'openssl', team: 'a' })).toEqual({ pkg: 'openssl', team: 'a', group: undefined, kind: undefined, state: 'open', severity: 'critical' })
    expect(leftFilters('exploited', { package: 'openssl' })).toMatchObject({ kev: 'yes', state: 'open' })
    expect(leftFilters('critical', { noFix: true })).toBeUndefined()
    expect(leftFilters('critical', { package: 'openssl', system: 'Ubuntu 22.04' })).toBeUndefined()
    expect(leftFilters('likely', { package: 'openssl' })).toBeUndefined()
    expect([leftWords('nobuild', 1), leftWords('decided', 57), leftWords('of a later version', 2)]).toEqual(['on an image whose build is not known', 'with a decision', 'of a later version'])
  })
  it('warns when half of what is open goes at once', () => {
    expect([shareText(1, 1000), shareText(38, 100), shareText(50, 100), shareText(0, 0)]).toEqual([{ text: 'less than 1%', most: false }, { text: '38%', most: false }, { text: '50%', most: true }, { text: '0%', most: false }])
  })
  it('says all of it only when it is all', () => {
    expect([shareText(999, 1000).text, shareText(3, 3).text, shareText(23, 40).text]).toEqual(['more than 99%', '100%', '58%'])
  })
  it('keeps what is gone apart from what came back', () => {
    const back = [{ why: 'gone', text: '', count: 88 }, { why: 'fix', text: '', count: 14 }, { why: 'higher', text: '', count: 1 }]
    expect([cameBack(back), isGone(back), cameBack([]), isGone([])]).toEqual([15, 88, 0, 0])
    expect([endText({ how: 'expired', at: '2027-03-01' }), endText({ how: 'unreadable' })]).toEqual(['Ended on its date 1 Mar 2027', 'Cannot be read, so it holds for nothing'])
  })
})
