import { expect, it } from 'vitest'
import { lostSince, lostText } from './DecisionCell'

it('says why a finding is open that Wazuh does not report any more', () => {
  const since = '2026-12-01'
  expect(lostText({ since, sure: false, checked: false })).toMatch(/^Wazuh does not report it at the moment \(since .+\)\. It stays open until something proves that it is fixed$/)
  expect(lostText({ checked: true, since, program: 'Tool Runtime - 8.0.21 (x64) 64.84.40925', sure: true })).toMatch(/^Not in Wazuh since .+, but Tool Runtime - 8\.0\.21 \(x64\) 64\.84\.40925 is still installed$/)
  expect(lostText({ checked: true, since, program: 'Tool 3', sure: false })).toMatch(/nothing proves that Tool 3 does not have it$/)
  expect(lostText({ checked: true, since, program: 'Tool 3', sure: false, why: 'versions-not-noted' })).toMatch(/nothing proves that Tool 3 does not have it: not all versions that had it were noted, so it is not known whether the installed one is among them$/)
  expect(lostText({ checked: false, since, sure: false, by: 'Nessus', why: 'fewer-rights', scans: 2 })).toMatch(/^Not in Nessus since .+, but not proven to be fixed: the scan could see less than before \(2 scans looked for it since\)$/)
  expect(lostText({ checked: true, since, program: 'Tool 2.7.18', sure: false, why: 'another-main-version', seen: 'Tool 3.11.4' })).toMatch(/^Not in Wazuh since .+\. Tool 3\.11\.4 is no longer in the list of programs; Tool 2\.7\.18 is\. FlawForge cannot tell whether the finding is about it$/)
  const kernel = { since, checked: true, program: 'kernel-core 5.14.0-687.66.1.el9_8', limit: '5.14.0-741.20.1.el9_9' }
  expect(lostText({ ...kernel, sure: true })).toMatch(/^Not in Wazuh since .+\. Red Hat fixed it in 5\.14\.0-741\.20\.1\.el9_9; installed is kernel-core 5\.14\.0-687\.66\.1\.el9_8$/)
  expect(lostText({ ...kernel, sure: false })).toMatch(/installed is kernel-core .+, and it is not known whether that one is fixed$/)
  expect(lostText({ checked: true, since, sure: false })).toMatch(/it is not known whether its program is still there$/)
  expect(lostText({ since, sure: false, checked: true, by: 'Trivy', why: 'updated', seen: 'openssl 3.0.1-1.el9 is now 3.0.1-2.el9' })).toMatch(/^Trivy has not reported it since .+, and the package was updated: openssl 3\.0\.1-1\.el9 is now 3\.0\.1-2\.el9\. It is not confirmed that this version fixes it$/)
  expect(lostText({ since, sure: false, checked: false, by: 'Nessus', why: 'fewer-rights', scans: 2 })).toMatch(/^Not in Nessus since .+, but not proven to be fixed: the scan could see less than before \(2 scans looked for it since\)$/)
})
it('has a short form for the lists', () => {
  expect(lostSince({ since: '2026-12-01', by: 'Trivy' })).toBe('Not in Trivy since 1 Dec 2026')
  expect(lostSince({ since: '2026-12-01' })).toBe('Not in Wazuh since 1 Dec 2026')
})

it('says that the host still runs the kernel of before', () => {
  expect(lostText({ since: '2026-12-01', program: 'kernel 5.14.0-687.65.1.el9_8.x86_64', sure: true, checked: true, runs: true })).toBe(
    'Not in Wazuh since 1 Dec 2026: a kernel without it is installed. The host still runs kernel 5.14.0-687.65.1.el9_8.x86_64, which has it',
  )
})

it('says what to do when nothing shows that the build of the system has the fix', () => {
  const lost = { since: '2026-12-01', checked: true, sure: false }
  for (const program of ['Microsoft Windows 11 Pro 10.0.26200.7100', 'Microsoft Windows Server 2025 Standard 10.0.26100.4000', 'macOS 15.2']) {
    expect(lostText({ ...lost, program })).toBe(`Not in Wazuh since 1 Dec 2026, but nothing proves that ${program} has the fix. Look at the host, and mark it as checked`)
  }
  // A program of the system's vendor is not the system, and a build with the flaw still says that it has it.
  expect(lostText({ ...lost, program: 'Microsoft Windows Desktop Runtime 8.0.1' })).toMatch(/nothing proves that Microsoft Windows Desktop Runtime 8\.0\.1 does not have it$/)
  expect(lostText({ ...lost, sure: true, program: 'Microsoft Windows 11 Pro 10.0.26200.6900' })).toMatch(/6900 is still installed$/)
})

it('names the way to close what a list that may not be complete leaves open', () => {
  expect(lostText({ checked: true, since: '2026-12-01', sure: false, why: 'list-in-part' })).toMatch(/proves nothing\. Someone who has looked at the host can mark it as checked$/)
})

it('says since when a program is missing', () => {
  const lost = { since: '2026-12-01', sure: false, checked: true, why: 'only-while-signed-in', seen: 'Example Reader' }
  const why = 'That does not show that it was removed: Wazuh can lose a part of a list, and it sees programs of a Windows user only while that user is signed in'
  expect(lostText({ ...lost, missing: '2026-12-03' })).toBe('Not in Wazuh since 1 Dec 2026. Example Reader has not been in the list of programs since 3 Dec 2026. ' + why)
  expect(lostText({ ...lost, seen: undefined })).toBe('Not in Wazuh since 1 Dec 2026. Its program is no longer in the list of programs. ' + why)
})

it('says that the version with the flaw was beside another one', () => {
  const beside = 'requests 2.31.0 was beside requests 2.32.4 on this host until 2026-12-24, and it is only missing now'
  expect(lostText({ since: '2026-12-25', sure: false, checked: true, why: 'only-while-signed-in', seen: 'requests', beside })).toBe(`Not in Wazuh since 25 Dec 2026. ${beside}. A newer version alone does not show that the old one was replaced`)
})
