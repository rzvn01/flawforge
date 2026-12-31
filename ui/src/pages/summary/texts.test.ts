import { describe, expect, it } from 'vitest'
import { acceptedText, changeText, criticalText, cveText, datesProblem, hostTexts, lookText, movedText, onTimeText, periodChoices, signed } from './texts'

const day = { thenDay: '2026-11-30', nowDay: '2026-12-31' }
describe('the summary', () => {
  it('says how a figure changed', () => {
    expect(changeText({ then: 1000, now: 880, ...day })).toBe('120 fewer (12%) than on 30 Nov: 1,000')
    expect(changeText({ then: 1000, now: 1001, ...day })).toBe('1 more (<1%) than on 30 Nov: 1,000')
    expect(changeText({ then: 0, now: 3, ...day })).toBe('3 more than on 30 Nov: 0')
    expect(changeText({ then: 5, now: 5, ...day })).toBe('the same as on 30 Nov: 5')
    expect(changeText({ then: null, now: 5, thenDay: null, nowDay: '2026-12-31' })).toBe('nothing earlier to compare with')
    expect(changeText({ then: null, now: null, thenDay: null, nowDay: null })).toBe('not recorded')
    expect([signed(5), signed(0), signed(-1200)]).toEqual(['+5', '0', '−1,200'])
  })
  it('says when a number is small because of decisions', () => {
    const accepted = { findings: 1287, levels: [0, 0, 1000, 175, 112], exploited: 45, others: 0, new: 1287 }
    const critical = { then: 112, now: 112, ...day }
    expect(criticalText({ critical, criticalOpen: 0 })).toBe('the same as on 30 Nov: 112. None of them are open, 112 closed by a decision')
    expect(criticalText({ critical, criticalOpen: 112 })).toBe('the same as on 30 Nov: 112')
    expect(movedText({ then: 1287, now: 0, ...day })).toBe('Open findings, 1,287 fewer')
    expect(acceptedText(accepted)).toBe('The risk of 1,287 findings is accepted today: 112 critical, 175 high, 1,000 medium. 45 of them are known exploited.')
    expect(onTimeText(0, accepted)).toBe('Nothing is open, because decisions close what was found: 1,287 findings accepted.')
    expect(onTimeText(5, accepted)).toBe('Every open finding is within its deadline.')
    expect(onTimeText(0, { ...accepted, findings: 0 })).toBe('No finding is open.')
  })
  it('names the last whole month and quarter, also in January', () => {
    const names = (now: string) => periodChoices(new Date(now)).slice(1, 3).map(([, name]) => name)
    expect(names('2026-12-23T10:00:00Z')).toEqual(['Last month (November 2026)', 'Last quarter (Q3 2026)'])
    expect(names('2027-01-01T00:30:00Z')).toEqual(['Last month (December 2026)', 'Last quarter (Q4 2026)'])
  })
  it('refuses dates that make no sense', () => {
    expect(datesProblem('', '2026-12-01', '2026-12-23')).toMatch(/^Choose/)
    expect(datesProblem('0202-12-01', '2026-12-01', '2026-12-23')).toMatch(/^Choose/)
    expect(datesProblem('2026-12-02', '2026-12-01', '2026-12-23')).toMatch(/after/)
    expect(datesProblem('2026-12-02', '2026-12-24', '2026-12-23')).toMatch(/future/)
    expect(datesProblem('2026-12-02', '2026-12-02', '2026-12-23')).toBe('')
  })
  it('says that more hosts is not worse security', () => {
    const none = { kinds: { host: 4 }, joinedKinds: {}, leftKinds: {}, then: 3, now: 4, ...day, joined: [], joinedCount: 0, left: [], leftCount: 0, joinedFindings: 0, joinedCritical: 0, leftFindings: 0, leftCritical: 0 }
    expect(hostTexts(none)).toEqual({ number: '4, 3 on 30 Nov', joined: 'None', left: 'None' })
    const both = hostTexts({ ...none, joined: ['web-1', 'web-2'], joinedCount: 5, joinedFindings: 90, joinedCritical: 4, left: ['db-1'], leftCount: 1, leftFindings: 1 })
    expect(both.joined).toBe('5: web-1, web-2 and 3 more. They brought 90 findings, 4 critical. This is not a worse security state: these assets were not scanned before.')
    expect(both.left).toBe('1: db-1. It had 1 finding, 0 critical. These do not count as fixed.')
    const images = hostTexts({ ...none, now: 43, kinds: { host: 3, image: 40 }, joined: ['shop:1'], joinedCount: 40, joinedKinds: { image: 40 } })
    expect(images).toMatchObject({ number: '43: 3 hosts and 40 images, 3 on 30 Nov', joined: '40 images: shop:1 and 39 more. Nothing was found there so far.' })
    // The end of an earlier time is not today, so the kinds of today would not add up to it.
    expect(hostTexts({ ...none, now: 41, kinds: { host: 3, image: 40 } }).number).toBe('41 hosts and images on 31 Dec, 3 on 30 Nov')
    expect(lookText({ scanners: ['Greenbone'], kinds: { host: 2 }, findings: 9, critical: 1 })).toMatch(/^Greenbone looked at 2 hosts for the first time and found 9 findings, 1 critical\. This is not a worse/)
    expect(cveText({ top: 'CVE-1', cves: 1 })).toBe('CVE-1')
    expect(cveText({ top: 'CVE-1', cves: 20 })).toBe('CVE-1 and 19 more')
  })
})
