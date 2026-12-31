import { expect, test } from 'vitest'
import { besideFigure, listLostHost, listWithoutHost, notJudgedHost, nothingFound, reportedOldHost, uncheckedHost, uncheckedLine, uncheckedReport, unsureHost } from './unchecked'

const some = { hosts: 209, systems: [{ name: 'Microsoft Windows Embedded Standard', hosts: 197 }, { name: 'Unheard Linux 3', hosts: 12 }] }

test('hosts whose system nobody seems to check', () => {
  expect(besideFigure(null)).toBeUndefined()
  expect(besideFigure(null, true)).toBe('Not known whether Wazuh checks all systems')
  expect(unsureHost('X')).toContain('That can be right, or Wazuh does not check this system.')
  expect(besideFigure(some)).toBe('System seems unchecked on 209 hosts')
  expect(uncheckedLine(some)).toBe("hosts' system seems unchecked: Microsoft Windows Embedded Standard and 1 more system")
  expect(uncheckedReport(some)).toBe('Microsoft Windows Embedded Standard (197), Unheard Linux 3 (12)')
  expect(uncheckedHost('X')).toContain('no flaw of the system itself on any host with X. It may not know this system')
})

test('findings and the list of programs do not fit together', () => {
  expect(notJudgedHost({ programs: 1, name: 'curl', version: '7.81', with: 40, of: 42 })).toMatch(/nothing here for 1 program, although .* for curl 7\.81, for example, 40 of 42\./)
  expect(reportedOldHost({ programs: 200, more: true, name: 'curl', version: '7.81', now: '8.0' })).toMatch(/for at least 200 programs: curl 7\.81, for example, while its list of programs has 8\.0\. These findings stay open/)
})

test('a host without findings says why', () => {
  expect(nothingFound({ hadFindings: true })).toMatch(/is gone/)
  expect(nothingFound({ noPrograms: true })).toMatch(/nothing was checked/)
  expect(nothingFound({})).toMatch(/reports no finding/)
})

test('a list of programs that has lost a part says what that means and advises no restart', () => {
  expect(listLostHost('bash')).toMatch(/not complete: bash is missing\..*in a cluster it can stay like this until Wazuh is updated \(Wazuh issue 41961\)\.$/)
  expect(listLostHost('*')).toMatch(/Check its package database\.$/)
  expect(listWithoutHost('Tool 7')).toBe('Wazuh reported findings of Tool 7 here while its list of the programs of this host did not have it. So the list may not be complete, and FlawForge does not count anything as removed there until it has Tool 7 again.')
  expect(listWithoutHost('Tool 7', '2026-12-31')).toMatch(/does not count anything as removed there until 31 Dec 2026, unless something else is missing by then\.$/)
  expect(listLostHost('bash') + listLostHost('*') + listWithoutHost('x')).not.toMatch(/restart/i)
})
