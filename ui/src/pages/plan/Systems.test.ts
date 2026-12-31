import { expect, it } from 'vitest'
import type { SystemRow } from '@/types'
import { updateText } from './Systems'

it('says what can be done about a system, and never that all is well without support', () => {
  const row = { hosts: 5, toUpdate: 0, versions: [], steps: [], unfixed: 0, unchecked: 0, findings: 0, support: null } as unknown as SystemRow
  const ended = { state: 'ended' } as SystemRow['support']
  expect([
    updateText({ ...row, toUpdate: 3, versions: ['0:5.14.0'] }), updateText({ ...row, toUpdate: 3, versions: ['1', '2'] }), updateText({ ...row, toUpdate: 3, versions: ['1'], support: ended }),
    updateText({ ...row, unchecked: 5, support: ended }), updateText({ ...row, support: ended }), updateText({ ...row, unfixed: 9, findings: 9, support: ended }), updateText({ ...row, unfixed: 9, findings: 9 }), updateText(row),
  ]).toEqual(['5.14.0', 'Depends on the version', '1', 'Not checked by Wazuh', 'No more updates', 'No more updates', 'No fix available', 'None of the system itself'])
  expect(updateText({ ...row, toUpdate: 3, versions: ['0:6.12.53'], steps: ['kernel'] })).toBe('kernel 6.12.53')
  expect(updateText({ ...row, toUpdate: 3, versions: ['10.0.26100.1'], steps: ['Microsoft Windows 11 Pro 10.0.26100.1'] })).toBe('10.0.26100.1')
})
