import { describe, expect, it } from 'vitest'
import type { SettingValues } from '@/types'
import { nameOfSetting, onNewer, problemIn, toDraft, toValues, withKey, type Draft } from './draft'

const values: SettingValues = {
  sla: { days: { critical: 15, high: 30, medium: 90, low: 180, unknown: 180 }, kev: 15, criticalShare: 50 },
  owners: { 'g-web': 'Web team' },
  hostOwners: [{ match: 'web-*', team: 'g-web' }],
  deadlineRules: [{ team: 'g-web', days: { critical: 7, high: 14, medium: 30, low: 90, unknown: 90 }, kev: 7 }, { match: 'test-*', days: { critical: 60, high: 90, medium: 180, low: 365, unknown: 365 }, kev: 30 }],
  hostContext: [{ match: 'Database servers', critical: true, exposed: false, control: '', window: '2nd Sunday' }],
  defaultExpiryDays: 30,
  maxExpiryDays: 365,
  quietDays: 30,
  supportMonths: 6,
  scanDays: 14,
  support: [{ match: 'Contract', until: '2028-10-10', paid: true, reason: '' }],
  notice: '',
  appearance: { look: 'flawforge', mode: 'system', density: 'compact', layout: 'classic', language: 'auto', overview: '', accent: '', organization: '' },
  approval: 'off',
  reasonRequired: 'critical',
  teamReaderNotes: 'hidden',
  askExceptions: 'off',
  notify: { enabled: false, hour: 6, weekday: 1, dueDays: 3, recipients: [{ team: 'all', emails: ['a@example.org', 'b@example.org'] }] },
}
describe('the settings form', () => {
  it('gives back what it got', () => expect(toValues(toDraft(values))).toEqual(values))
  it('reads facts whose empty fields the server left out', () => {
    expect(toValues(toDraft({ ...values, hostContext: [{ match: 'Kiosks' }] })).hostContext).toEqual([{ match: 'Kiosks', critical: false, exposed: false, control: '', window: '' }])
  })
  it('keeps what is edited here and takes the rest from what somebody else saved', () => {
    const draft = { ...toDraft(values), notice: 'Tonight', dueDays: '5' }
    const now = { ...values, maxExpiryDays: 200, notice: 'Theirs', owners: { 'g-web': 'Web team', 'g-db': 'Databases' } }
    expect(toValues(onNewer(draft, values, now))).toEqual({ ...now, notice: 'Tonight', notify: { ...values.notify, dueDays: 5 } })
  })
  it('drops lines that say nothing', () => {
    const draft = toDraft(values)
    draft.hostOwners.push(withKey({ match: ' ', team: 'g-web' }))
    draft.hostContext.push(withKey({ match: '', critical: false, exposed: false, control: '', window: '' }))
    expect(toValues(draft)).toEqual(values)
  })
  it('keeps who gets the monthly report alone apart from the others', () => {
    const more = { ...values, sla: { ...values.sla, exploitedLists: 'both' as const }, notify: { ...values.notify, monthDay: 2, newFindings: 'high' as const, monthlyRecipients: [{ team: 'g-web', emails: ['c@example.org'] }] } }
    expect(toValues(toDraft(more))).toEqual(more)
    expect(toDraft(more).recipients.map((r) => r.only)).toEqual(['', 'monthly'])
  })
  it('has no weekly report without a weekday', () => expect(toValues({ ...toDraft(values), weekday: '' }).notify.weekday).toBeNull())
  it('takes addresses parted by commas, semicolons or spaces', () => {
    const draft = { ...toDraft(values), recipients: [withKey({ team: 'all', emails: 'a@example.org; b@example.org c@example.org,', only: '' })] }
    expect(toValues(draft).notify.recipients[0]?.emails).toHaveLength(3)
  })
  it('names the tab with the problem', () => {
    const draft = toDraft(values)
    expect(problemIn(draft)).toBeNull()
    expect(problemIn({ ...draft, owners: [...draft.owners, withKey({ id: ' g-web ', name: 'Again' })] })?.tab).toBe('teams')
    expect(problemIn({ ...draft, recipients: [withKey({ team: 'all', emails: ' ', only: '' })] })?.tab).toBe('notifications')
  })
  it.each([
    ['sla-high', 'general', (d) => ({ ...d, days: { ...d.days, high: '' } })],
    ['sla-kev', 'general', (d) => ({ ...d, kev: '' })],
    ['sla-share', 'general', (d) => ({ ...d, criticalShare: '' })],
    ['defaultExpiryDays', 'general', (d) => ({ ...d, defaultExpiryDays: '' })],
    ['maxExpiryDays', 'general', (d) => ({ ...d, maxExpiryDays: '' })],
    ['quietDays', 'general', (d) => ({ ...d, quietDays: '' })],
    ['quietDays', 'general', (d) => ({ ...d, quietDays: ' ' })],
    ['scanDays', 'general', (d) => ({ ...d, scanDays: '' })],
    ['supportMonths', 'general', (d) => ({ ...d, supportMonths: '' })],
    ['n-due', 'notifications', (d) => ({ ...d, dueDays: '' })],
  ] as [string, string, (d: Draft) => Draft][])('does not take an empty %s for a 0', (name, tab, emptied) => {
    expect(problemIn(emptied(toDraft(values)))).toMatchObject({ tab, at: `[name=${name}]` })
  })
  it('does not take an empty number of a deadline rule for a 0', () => {
    const draft = toDraft(values)
    const [first, ...others] = draft.deadlineRules
    if (!first) throw Error('no rule')
    expect(problemIn({ ...draft, deadlineRules: [...others, { ...first, kev: '' }] })?.tab).toBe('general')
    expect(problemIn({ ...draft, deadlineRules: [...others, { ...first, days: { ...first.days, low: '' } }] })?.tab).toBe('general')
  })
  it('saves a 0 that was typed', () => {
    const draft = { ...toDraft(values), quietDays: '0', supportMonths: '0' }
    expect(problemIn(draft)).toBeNull()
    expect(toValues(draft)).toMatchObject({ quietDays: 0, supportMonths: 0 })
  })
  it('names a setting it does not know by its key', () => {
    expect(nameOfSetting('sla')).toBe('Remediation deadlines')
    expect(nameOfSetting('later')).toBe('later')
  })
})
