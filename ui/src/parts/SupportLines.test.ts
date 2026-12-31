import { expect, it } from 'vitest'
import type { Support } from '@/types'
import { supportText } from './SupportLines'

it('says that support ended only when it has', () => {
  const s: Support = { name: 'Windows Server 2016', kind: 'system', ends: '2027-01-12', state: 'soon', page: '' }
  const rule = { until: '2030-01-01', reason: 'the machine needs it' }
  expect(supportText(s)).toBe('support ends on 12 Jan 2027')
  expect(supportText({ ...s, ...rule })).toBe('support ends on 12 Jan 2027, then stays without support until 1 Jan 2030: the machine needs it')
  expect(supportText({ ...s, ...rule, state: 'stays' })).toBe('support ended on 12 Jan 2027, stays without support until 1 Jan 2030: the machine needs it')
  // A contract moves the end itself.
  expect(supportText({ ...s, until: '2027-03-01', paid: true })).toBe('paid support ends on 1 Mar 2027')
})
