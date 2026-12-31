import { expect, it } from 'vitest'
import type { Why } from '@/types'
import { reasonText, saysText } from './whyText'

const why = (change: Partial<Why> = {}): Why => ({
  cve: 'CVE-2027-1',
  host: 'h',
  name: 'web-01',
  kind: 'host',
  group: 'Web servers',
  os: 'Ubuntu 24.04',
  state: 'needs-review',
  seen: '2026-12-01',
  scanners: ['Wazuh'],
  packages: [],
  looks: [{ scanner: 'Trivy', at: null }],
  stale: null,
  closes: [],
  unknown: [],
  ...change,
})

it('says the limit and whose word it is', () => {
  const p = { scanner: 'Wazuh', pkg: 'openssl', version: '3.0.1', fix: { version: '3.0.9', exact: true } }
  expect(saysText(p)).toBe('3.0.9, says Wazuh')
  expect(saysText({ ...p, source: 'Canonical Security Tracker' })).toBe('3.0.9, says Canonical Security Tracker, in Wazuh')
  expect(saysText({ ...p, fix: { version: '3.0.8', exact: false } })).toBe('after 3.0.8, says Wazuh')
  expect(saysText({ ...p, scanner: 'Trivy', fixed: '3.0.9, 1.1.1w' })).toBe('3.0.9, 1.1.1w, says Trivy')
  expect(saysText({ ...p, fix: null })).toBe('Not known: Wazuh names no version')
  expect(saysText({ ...p, scanner: 'Trivy', fix: null, noFix: 'will-not-fix' })).toBe('Will not be fixed, says Trivy')
})
it('is a text for a colleague, with both versions of a package and what nobody knows', () => {
  const one = { scanner: 'Trivy', pkg: '@scope/log', fix: null }
  const text = reasonText(why({ packages: [{ ...one, version: '1.0', where: ['a/b.jar'] }, { ...one, version: '2.0', kept: true }], closes: ['Install it.'], unknown: ['No scanner says it.'] }), 'Awaiting review', 'https://flawforge.example.org/x')
  expect(text.split('\n')).toEqual([
    'Why web-01 has CVE-2027-1',
    'Host: web-01, Ubuntu 24.04, Web servers',
    'State in FlawForge: Awaiting review',
    '',
    'Package: `@scope/log`',
    'Installed: 1.0',
    'Fixed in: Not known: Trivy names no version',
    'Where: a/b.jar',
    'Found by: Trivy',
    '',
    'Package: `@scope/log`',
    'Installed: 2.0',
    'Fixed in: Not known: Trivy names no version',
    'Where: Not known',
    'Found by: Trivy, but not in its last report',
    '',
    'First seen: 1 Dec 2026',
    'Last look: Trivy not known when',
    '',
    'What closes it:',
    '- Install it.',
    '',
    'Not known:',
    '- No scanner says it.',
    '',
    'https://flawforge.example.org/x',
  ])
})
