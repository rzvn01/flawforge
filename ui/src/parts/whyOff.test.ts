import { describe, expect, it } from 'vitest'
import { host, summary } from '@/test/data'
import type { DecisionRow, User } from '@/types'
import { whyNoApproval, whyNoChange, whyNoneToApprove, whyNoReviewOf, whyNoRule, whyNotAdmin, whyNotAll, whyNotAnalyst, whyNotMany, whyNotWithin } from './whyOff'

const as = (user: Partial<User>, change = {}) => summary({ user: { ...summary().user, ...user }, ...change })
const analyst = as({}), reader = as({ edit: false }), teamAnalyst = as({ edit: false, teamReader: true, teamDecides: true }), pause = as({}, { stale: true })
const row = (change: Partial<DecisionRow> = {}): DecisionRow => ({ id: '1', actor: 'bob', at: '2026-12-22T10:00:00Z', active: false, waiting: true, editWaiting: false, covered: 0, overdue: 0, unconfirmed: 0, confirmed: false, mayApprove: true, ...change })

describe('a control that cannot be used says why', () => {
  it('for what is about any host', () => {
    expect(whyNotAll(analyst)).toBeUndefined()
    expect(whyNotAll(reader)).toMatch(/not decide/)
    expect(whyNotAll(teamAnalyst)).toMatch(/one by one/)
    expect(whyNotAll(pause)).toMatch(/paused/)
  })
  it('for many findings at once', () => {
    expect(whyNotMany(analyst, 3)).toBeUndefined()
    expect(whyNotMany(analyst, 0)).toBe('No finding awaits review here')
    expect(whyNotMany(reader, 0)).toMatch(/not decide/)
  })
  it('for many findings of a list with filters that such a decision does not know', () => {
    expect(whyNotWithin({ group: 'Web', team: 'none', kind: 'host', q: 'ssl', take: '10', first: 'critical' })).toBeUndefined()
    expect(whyNotWithin({ critical: 'yes' }, 'image')).toBe('A decision for many findings cannot be limited to business-critical images. Remove this filter first')
    expect(whyNotWithin({ scanner: 'Trivy', versions: 'newest' })).toBe('A decision for many findings cannot be limited to one scanner and the newest versions of images. Remove these filters first')
  })
  it('for the hosts of a CVE, where a pause is only about what Wazuh reports', () => {
    const wazuh = { hosts: [host('a')] }, other = { hosts: [host('b', { scanners: ['Trivy'] })] }
    expect(whyNoReviewOf(analyst, wazuh)).toBeUndefined()
    expect(whyNoReviewOf(teamAnalyst, wazuh)).toBeUndefined()
    expect(whyNoReviewOf(reader, wazuh)).toMatch(/not decide/)
    expect(whyNoReviewOf(pause, wazuh)).toMatch(/paused/)
    expect(whyNoReviewOf(pause, other)).toBeUndefined()
    expect(whyNoRule(pause, other)).toBeUndefined()
    expect(whyNoRule(teamAnalyst, wazuh)).toMatch(/one by one/)
    expect(whyNoRule(reader, wazuh)).toMatch(/not decide/)
  })
  it('for what is no decision', () => {
    expect(whyNotAnalyst(analyst, 'write comments')).toBeUndefined()
    expect(whyNotAnalyst(teamAnalyst, 'write comments')).toBe('Only people who see all hosts can write comments')
    expect(whyNotAnalyst(pause, 'write comments')).toMatch(/paused/)
    expect(whyNotAdmin(analyst, 'change it')).toBe('Only an administrator can change it')
    expect(whyNotAdmin(as({ admin: true }), 'change it')).toBeUndefined()
    expect(whyNotAdmin(as({ admin: true }, { demo: { copy: null } }), 'change it')).toMatch(/demo/)
  })
  it('for a change of one decision', () => {
    expect(whyNoChange(analyst, row())).toBeUndefined()
    expect(whyNoChange(reader, row({ byTeam: true }))).toMatch(/not decide/)
    expect(whyNoChange(teamAnalyst, row({ byTeam: true }))).toBeUndefined()
    expect(whyNoChange(teamAnalyst, row())).toMatch(/Only an analyst/)
    expect(whyNoChange(pause, row())).toMatch(/paused/)
    expect(whyNoChange(analyst, row({ editWaiting: true }))).toBe('An edit of this decision is awaiting approval')
    expect(whyNoApproval(analyst, row({ editWaiting: true }))).toBeUndefined()
  })
  it('for an approval', () => {
    expect(whyNoApproval(analyst, row())).toBeUndefined()
    expect(whyNoApproval(analyst, row({ outdated: true }))).toMatch(/has ended/)
    expect(whyNoApproval(analyst, row({ mayApprove: false }))).toBe('Another person has to approve it')
    expect(whyNoApproval(as({}, { approval: 'admin' }), row({ mayApprove: false }))).toBe('Another administrator has to approve it')
  })
  it('for the approval of all that is shown', () => {
    const waiting = as({}, { toApprove: 2 })
    expect(whyNoneToApprove(analyst, [])).toBe('Nothing is awaiting your approval')
    expect(whyNoneToApprove(waiting, [row()])).toBeUndefined()
    expect(whyNoneToApprove(waiting, [row({ outdated: true })])).toBe('Nothing on this page is for you to approve')
    expect(whyNoneToApprove(waiting, [row({ many: { findings: 9, cves: 2, hosts: 5, holds: 9 } })])).toMatch(/^Open a decision for many/)
    expect(whyNoneToApprove(reader, [row()])).toMatch(/not decide/)
  })
})
