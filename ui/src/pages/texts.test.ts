import { describe, expect, it } from 'vitest'
import { summary } from '@/test/data'
import type { DecisionRow } from '@/types'
import { dayFromNow, plural, share } from '@/words'
import { extendedEnd } from '@/panels/ChangeDialog'
import { noteFor } from './decisions/note'
import { openText, scopeText } from './decisions/scopeText'
import { decisionTabs } from './decisions/tabs'
import { factsSentence } from './HostPage'
import { agentSentence } from './Hosts'
import { weeksOf } from './reports/weeks'

const data = summary()
/** A row with the fields the server always sends. */
const row = (change: Partial<DecisionRow> = {}): DecisionRow => ({ id: '1', actor: 'ada', at: '2026-12-22T10:00:00Z', active: true, waiting: false, editWaiting: false, covered: 0, overdue: 0, unconfirmed: 0, confirmed: false, ...change })

describe('decisions', () => {
  it('say what stands behind them', () => {
    expect(noteFor(row(), data)).toBeNull()
    expect(noteFor(row({ state: 'fixed' }), data)?.text).toBe('waiting for Wazuh')
    expect(noteFor(row({ state: 'fixed', confirmed: true }), data)?.text).toBe('Confirmed by Wazuh')
    expect(noteFor(row({ unconfirmed: 1 }), data)).toEqual({ text: 'Not confirmed on 1 host', look: 'late' })
    expect(noteFor(row({ unconfirmed: 2 }), summary({ kinds: { host: 3, image: 2 } }))?.text).toBe('Not confirmed on 2 hosts and images')
    expect(noteFor(row({ justification: 'component_not_present' }), data)?.text).toBe('Component not present')
    expect(noteFor(row({ active: false, revokes: '0' }), data)?.text).toBe('Revocation')
    expect(noteFor(row({ active: false }), data)?.text).toBe('Inactive')
  })
  it('say what a request would change', () => {
    const asks = { active: false, waiting: true }
    expect(noteFor(row(asks), data)?.text).toBe('New decision')
    expect(noteFor(row({ ...asks, before: { state: 'risk-accepted', expires: '2027-01-31' } }), data)?.text).toBe('Edit, now Risk accepted to 31 Jan 2027')
    expect(noteFor(row({ ...asks, outdated: true }), data)?.look).toBe('late')
  })
  it('name their scope', () => {
    expect(scopeText({ value: '*' })).toBe('All hosts')
    expect(scopeText({ value: '*' }, { host: 3 })).toBe('All hosts')
    expect(scopeText({ value: '*' }, { host: 3, image: 2 })).toBe('All hosts and images')
    expect(scopeText({ value: 'x', label: 'web-1' })).toBe('web-1')
    expect(scopeText({ value: 'Selected hosts', hostNames: ['a', 'b'], count: 240 })).toBe('a +239')
    expect(scopeText({})).toBe('')
    // Nobody reads "All hosts" while some still await review.
    expect(scopeText({ value: '*', inScope: 43, holds: 43 })).toBe('All hosts')
    expect(scopeText({ value: '*', inScope: 43, holds: 24, count: 24 })).toBe('24 of 43 hosts')
    expect(scopeText({ value: 'Web', inScope: 3, holds: 2 })).toBe('Web, 2 of 3 hosts')
    expect(scopeText({ value: '*', count: 24 })).toBe('24 hosts')
    expect(scopeText({ value: '*', count: 24, future: true })).toBe('All hosts')
    expect([openText({ unreviewed: 19 }), openText({ unreviewed: 1 }), openText({ unreviewed: 0 })]).toEqual(['19 await review', '1 awaits review', ''])
  })
  it('show every tab, and say why there is nothing behind one', () => {
    const off = (change = {}, page = 'Rules' as const) => decisionTabs(summary(change), page).flatMap((t) => (t.off ? [t.name] : []))
    expect(decisionTabs(summary(), 'Rules').map((t) => t.name)).toEqual(['Current', 'Rules', 'For many findings', 'Expiring', 'Approvals', 'My teams', 'Requests', 'Audit log'])
    expect(off()).toEqual(['Approvals', 'Requests'])
    expect(off({ approval: 'admin', askExceptions: 'readers', user: { ...data.user, groups: undefined } })).toEqual(['My teams'])
  })
  it('are extended on top of what is left, up to the longest one', () => {
    expect(extendedEnd(dayFromNow(10), 30, 365)).toBe(dayFromNow(40))
    expect(extendedEnd('2020-01-01', 30, 365)).toBe(dayFromNow(30))
    expect(extendedEnd(null, 30, 365)).toBe(dayFromNow(30))
    expect(extendedEnd(dayFromNow(350), 30, 365)).toBe(dayFromNow(365))
  })
})
describe('hosts', () => {
  it('are counted by the state of their agent', () => {
    expect(agentSentence({ agents: { total: 3, byStatus: { active: 2, removed: 1 }, noData: 1, clean: 0 } })).toBe('3 hosts: 2 active, 1 removed from Wazuh. 1 reports no vulnerability data.')
    expect(agentSentence({ agents: { total: 9, byStatus: { active: 9 }, noData: 0, clean: 1 } })).toMatch(/0 report no vulnerability data, 1 has no open findings\.$/)
    expect(agentSentence({ agents: null })).toMatch(/^Machines with findings/)
  })
  it('say what their facts mean', () => {
    expect(factsSentence({ context: { critical: true }, beforeWindow: 1 }, data)).toBe('Business-critical: deadlines are 50% of the normal time. 1 open finding is due before the next maintenance window.')
    expect(factsSentence({ context: { window: 'Sunday' }, beforeWindow: 3 }, data)).toBe('')
    expect(factsSentence({ context: undefined, beforeWindow: null }, data)).toBe('')
    const own = { rule: 'rule 1 (hosts test-*)', days: { critical: 60, high: 90, medium: 180, low: 365, unknown: 1 }, kev: 30 }
    expect(factsSentence({ context: undefined, beforeWindow: null, deadlines: own }, data)).toBe('Other deadlines by rule 1 (hosts test-*): critical 60 days, high 90 days, medium 180 days, low 365 days, no severity 1 day, known exploited 30 days.')
  })
})
describe('figures', () => {
  it('put days into weeks from Monday to Sunday', () => {
    const now = Date.parse('2026-12-22T12:00:00Z')
    const perDay = [
      { day: '2026-12-20', kind: 'fixed' as const, n: 2 },
      { day: '2026-12-14', kind: 'fixed' as const, n: 3 },
      { day: '2026-12-21', kind: 'reopened' as const, n: 1 },
      { day: '2026-11-30', kind: 'fixed' as const, n: 9 },
    ]
    expect(weeksOf({ perDay, since: '2026-12-01' }, now)).toEqual([
      { week: '2026-12-07', fixed: 0, reopened: 0, soFar: false },
      { week: '2026-12-14', fixed: 5, reopened: 0, soFar: false },
      { week: '2026-12-21', fixed: 0, reopened: 1, soFar: true },
    ])
    // A week without a change is a column of its own, and so is this week.
    expect(weeksOf({ perDay: [{ day: '2026-12-02', kind: 'fixed', n: 4 }], since: '2026-11-01' }, now).map((w) => [w.week, w.fixed, w.soFar])).toEqual([
      ['2026-11-30', 4, false],
      ['2026-12-07', 0, false],
      ['2026-12-14', 0, false],
      ['2026-12-21', 0, true],
    ])
    expect(weeksOf({ perDay: [], since: '2026-12-01' }, now)).toEqual([])
  })
  it('never round to none or all when some are left', () => {
    expect(share(1, 1000)).toBe('<1%')
    expect(share(999, 1000)).toBe('>99%')
    expect(share(0, 0)).toBe('–')
    expect(plural(2559789, 'finding')).toBe('2,559,789 findings')
  })
})
