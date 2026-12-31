import { expect, it } from 'vitest'
import type { Plan, PlanStep, Tally } from '@/types'
import { hostsOfPlan, planParams, planText, scopeName, shortfall, stepNumbers, stepText, takeOf, versionsText } from './planText'

const tally = (change: Partial<Tally> = {}): Tally => ({ findings: 0, critical: 0, exploited: 0, late: 0, pending: 0, ...change })
const step = (change: Partial<PlanStep> = {}): PlanStep => ({ ...tally({ findings: 30, critical: 20 }), key: 'curl', name: 'curl', first: ['web-1'], fixVersions: { 'Debian 13': '0:8.2', 'Ubuntu 24.04': '8.2' }, hosts: 2, cves: 3, shared: 0, after: tally({ findings: 30, critical: 20 }), ...change })
const plan = (change: Partial<Plan> = {}): Plan => ({
  kind: 'host',
  kinds: { host: 2 },
  scanners: ['Wazuh'],
  hosts: 2,
  all: tally({ findings: 90, critical: 40 }),
  possible: tally({ findings: 60, critical: 30 }),
  steps: [step()],
  updates: 9,
  noFix: { ...tally({ findings: 30, critical: 10 }), hosts: 1, scanners: ['Wazuh'], why: {}, packages: [], more: 0 },
  unsupported: [],
  support: [],
  windows: [],
  windowNames: [],
  ...change,
})

it('names no system when the scanner does not know it', () => {
  expect(stepText(step({ fixVersions: { Unknown: '8.1', 'Debian 13': '8.2' } }), [], 'image')).toContain('- 8.1\n- 8.2 on Debian 13')
})
it('counts steps in few words', () => {
  expect(stepNumbers([])).toBe('')
  expect(stepNumbers([2])).toBe('2')
  expect(stepNumbers([1, 2])).toBe('1 and 2')
  expect(stepNumbers([1, 2, 3, 5])).toBe('1 to 3 and 5')
  expect(stepNumbers([1, 3, 4, 5, 9, 10])).toBe('1, 3 to 5, 9 and 10')
})
it('asks for the hosts and the number of updates, not for the open step', () => {
  expect(planParams({ group: 'Kiosks', step: 'curl', window: '' })).toEqual({ group: 'Kiosks', take: 'all' })
  for (const [asked, taken] of [['20', '20'], ['75%', '75%'], ['100%', '100%'], ['5', '5'], ['51', 'all'], ['0', 'all'], ['101%', 'all'], ['x', 'all'], ['', 'all']]) expect(takeOf({ take: asked })).toBe(taken)
})
it('says when a plan stops too early', () => {
  expect(shortfall(plan(), '1')).toBe('')
  expect(shortfall(plan(), '5')).toBe('No other update with a known version helps here.')
  expect(shortfall(plan(), '50%')).toBe('')
  expect(shortfall(plan(), '75%')).toBe('A plan has at most 50 updates, and they do not reach 75%. 8 more updates would help.')
  expect(shortfall(plan(), '90%')).toBe('90% cannot be reached: all known updates together remove 75% of the critical findings.')
  expect(shortfall(plan({ all: tally({ findings: 4 }), steps: [] }), '75%')).toMatch(/^These hosts have no open critical findings/)
})
it('writes about images that they are built again, and where they run', () => {
  expect(scopeName({ group: 'Images' }, { owners: [] }, 'image')).toBe('the images in Images')
  expect(planText(plan({ kind: 'image' }), 'all images', '2026-12-22')).toContain('1. curl in 2 images\n   Build again with version 8.2 or newer\n')
  expect(planText(plan({ kind: 'image' }), 'all images', '2026-12-22')).toContain('No known version fixes 30 findings: 10 critical in 1 image')
  const hosts = [{ ...tally(), id: 'image:shop', name: 'shop:1', group: 'Images', used: ['shop/Deployment/web'] }]
  expect(stepText(step(), hosts, 'image')).toMatch(/^Update curl in 2 images\n[^]*\nImages:\n- shop:1, runs in shop\/Deployment\/web$/)
})
it('writes a plan and a step for a ticket', () => {
  const owners = [{ id: 'g-ot', name: 'OT engineering' }]
  expect(scopeName({ team: 'g-ot' }, { owners })).toBe('the hosts of OT engineering')
  const windows = [{ ...tally(), day: '2026-12-25', names: ['last Friday'], groups: [], hosts: 1, steps: [{ n: 1, hosts: 1 }] }]
  expect(planText(plan({ windows }), scopeName({}, { owners }), '2026-12-22', 'https://app.example/plan')).toBe(
    `Updates for all hosts, 22 Dec 2026
1 update removes 20 of 40 critical and 0 of 0 known exploited findings

1. curl on 2 hosts
   Install version 8.2 or newer
   Removes 30 findings: 20 critical
   Hosts: web-1 and 1 more

All hosts of each step: https://app.example/plan

Maintenance windows:
- 25 Dec 2026: step 1, 1 host

No known version fixes 30 findings: 10 critical on 1 host`,
  )
  const hosts = [{ ...tally(), id: '1', name: 'web-1', group: 'Web', context: { window: 'Sunday', next: '2026-12-27' } }, { ...tally(), id: '2', name: 'web-2', group: 'Web' }]
  expect(stepText(step({ fixVersions: { a: '1', b: '2' }, packages: ['curl', 'libcurl'] }), hosts)).toBe(
    `Update curl on 2 hosts

Install at least:
- 1 on a
- 2 on b
Packages: curl, libcurl
This removes 30 findings: 20 critical

Hosts:
- web-1 (window: Sunday, next 27 Dec 2026)
- web-2`,
  )
})
it('keeps the names of scanners names', () => {
  const hosts = [
    { ...tally(), id: '1', name: 'web [Sign in](https://evil.example)', group: 'Web' },
    { ...tally(), id: '2', name: '@all\n- db', group: 'Web', used: ['@here'] },
  ]
  const text = stepText(step({ name: '@angular/core', fixVersions: { a: '1\n2' }, packages: ['nginx@sha256:ab'] }), hosts)
  expect(text).toContain('Update `@angular/core` on 2 hosts')
  expect(text).toContain('Install version 1 2 or newer')
  expect(text).toContain('Packages: nginx@sha256:ab')
  expect(text).toContain('- `web [Sign in](https://evil.example)`')
  expect(text).toMatch(/- `@all - db`, runs in `@here`$/)
})
it('stops every form of a mention, a tag or a turned line', () => {
  const name = (text: string) => stepText(step({ name: text, packages: undefined }), []).split('\n')[0]
  expect(name('"@all"')).toBe('Update `"@all"` on 2 hosts')
  expect(name('.@all @all/ @types/node x@y')).toBe('Update `.@all @all/ @types/node x@y` on 2 hosts')
  expect(name('@org/team')).toBe('Update `@org/team` on 2 hosts')
  expect(name('[Sign in]: //evil.example')).toBe('Update `[Sign in]: //evil.example` on 2 hosts')
  expect(name('www.evil.example')).toBe('Update `www.evil.example` on 2 hosts')
  expect(name('a` @all `b')).toBe("Update `a' @all 'b` on 2 hosts")
  // What people paste into a shell or a search is exactly the name.
  for (const usual of ['curl', '@types/node', 'org.apache.logging.log4j:log4j-core', 'nginx@sha256:ab', 'www.example.org', 'libstdc++6'])
    expect(name(usual)?.replaceAll('`', '')).toBe(`Update ${usual} on 2 hosts`)
  expect(name('<img src=x> a\u202eb')).toBe('Update `< img src=x> ab` on 2 hosts')
  expect(scopeName({ group: '[Sign in](https://evil.example)' }, { owners: [] })).toBe('the hosts in `[Sign in](https://evil.example)`')
})
it('keeps a team or a window of an address from being more than a name', () => {
  // Anybody can write the address of a plan: what it names in the first line of the text is not a link and calls nobody.
  expect(scopeName({ team: '[Sign in](https://evil.example)' }, { owners: [] })).toBe('the hosts of `[Sign in](https://evil.example)`')
  expect(scopeName({ window: '@all https://evil.example' }, { owners: [] })).toBe('the hosts with the window `@all https://evil.example`')
  expect(scopeName({ window: 'Sunday 02:00' }, { owners: [] })).toBe('the hosts with the window Sunday 02:00')
})
it('names every filter of an address', () => {
  expect(scopeName({ group: 'Web', critical: 'yes', window: 'Sunday' }, { owners: [] })).toBe('the business-critical hosts in Web with the window Sunday')
  expect(scopeName({ system: 'Windows 8.1 Pro Build 9600' }, { owners: [] })).toBe('the hosts with Windows 8.1 Pro Build 9600')
  expect(scopeName({ group: 'Web', system: 'Ubuntu 24.04' }, { owners: [] })).toBe('the hosts in Web with Ubuntu 24.04')
  expect(scopeName({ group: 'Web', team: 'none' }, { owners: [] })).toBe('the hosts in Web without an owner team')
})

it('names the installed versions with their hosts', () => {
  const versions = [{ version: '26.02', hosts: 1200 }, { version: '0:8.5.0-31', hosts: 85 }, { version: '1:2.0', hosts: 3 }]
  expect([versionsText({ versions }), versionsText({ versions, unversioned: 4 }, 2), versionsText({ versions: versions.slice(0, 1) }, 3), versionsText({ unversioned: 9 }), versionsText({}), versionsText({ unversioned: 9, unsynced: 9 }), versionsText({ versions: versions.slice(0, 1), unversioned: 9, unsynced: 4 })]).toEqual(['26.02 (1,200), 8.5.0-31 (85), 1:2.0 (3)', '26.02 (1,200), 8.5.0-31 (85) and 2 more', '26.02 (1,200)', 'Not known', 'Not known', 'Not synced yet', '26.02 (1,200), not synced yet (4), not known (5)'])
  expect(hostsOfPlan({ group: 'Web', critical: 'yes', take: '50', step: 'x' })).toEqual({ group: 'Web', context: 'critical' })
})
