import { describe, expect, it } from 'vitest'
import { hintFor } from './decisions'
import type { Params } from './address'
import { progressText } from './handIn'
import { takenAlong } from './navigation'
import { guess } from './panels/AssetDialog'
import { inList } from './panels/cve/hostList'
import { noteFor } from './pages/decisions/note'
import { agentSentence } from './pages/Hosts'
import { sourceState } from './pages/Scanners'
import { partialText, signInText } from './pages/scanners/texts'
import { aOneOf, aScanner, asksForName, asksIfComplete, countKinds, countOf, countOfLevel, hasSeveral, headOf, headOfOne, isEmpty, kindOfId, kindsIn, kindsText, listed, manyOf, oneOf, onlyWazuh, placesText, shortNames, updateHead, withoutAdvice } from './scanners'
import { host, summary } from './test/data'
import type { DecisionRow, Taken } from './types'

const wazuh = { wazuh: true, scanners: ['Wazuh'] }
const both = { wazuh: true, scanners: ['Wazuh', 'Trivy'] }
const trivy = { wazuh: false, scanners: ['Trivy'] }

describe('scanners', () => {
  it('are named only when there are several', () => {
    expect([wazuh, both, trivy].map(hasSeveral)).toEqual([false, true, false])
    expect([wazuh, both, trivy].map(onlyWazuh)).toEqual([true, false, false])
    expect([wazuh, both, trivy].map(aScanner)).toEqual(['Wazuh', 'a scanner', 'Trivy'])
    // Wazuh counts before its first read too.
    expect(hasSeveral({ wazuh: true, scanners: ['Trivy'] })).toBe(true)
  })
  it('are written short', () => {
    expect(shortNames(['Wazuh', 'Trivy'])).toBe('Wazuh, Trivy')
    expect(shortNames(['Wazuh', 'Trivy', 'Grype'])).toBe('Wazuh +2')
    expect(listed(['Wazuh', 'Trivy', 'Grype'])).toBe('Wazuh, Trivy and Grype')
    expect(listed([])).toBe('')
  })
  it('find hosts, images and apps, and every number says which', () => {
    const mixed = { host: 1160, image: 356 }
    expect([undefined, {}, { host: 2 }, { image: 1 }, mixed].map((kinds) => oneOf(kinds))).toEqual(['host', 'host', 'host', 'image', 'host or image'])
    expect([aOneOf({ image: 1 }), aOneOf(mixed, 'group'), manyOf(mixed), manyOf()]).toEqual(['an image', 'a host, image or group', 'hosts and images', 'hosts'])
    expect([countOf(1, mixed), countOf(1240, mixed), countOfLevel(2, { host: 2 }, 'High')]).toEqual(['1 host or image', '1,240 hosts and images', '2 hosts rated High'])
    expect([headOfOne(mixed), headOfOne()]).toEqual(['Host, image', 'Host'])
    expect([{ host: 2, image: 0 }, { app: 1 }, mixed].map(headOf)).toEqual(['Hosts', 'Apps', 'Hosts, images'])
    expect([placesText(mixed), placesText()]).toEqual(['1,160 hosts and 356 images', '0 hosts'])
    expect([{ host: 1 }, mixed, { image: 1 }].map(updateHead)).toEqual(['Install at least', 'Install at least', 'Build with at least'])
    expect([{}, { kind: 'image' }, { kind: 'x' }].map((p) => kindsIn({ kinds: mixed }, p))).toEqual([mixed, { image: 1 }, mixed])
    expect(['image:shop/web:1', 'app:pay', '001@image'].map(kindOfId)).toEqual(['image', 'app', 'host'])
  })
  it('keep the choice of a kind on the way through the menu', () => {
    const from = { page: 'Vulnerabilities', params: { kind: 'image', q: 'x' } } as const
    expect((['Packages', 'Hosts', 'Plan', 'Vulnerabilities', 'Overview'] as const).map((to) => takenAlong(to, from))).toEqual([{ kind: 'image' }, { kind: 'image' }, { kind: 'image' }, {}, {}])
    // Every page under Updates has the same choice, so it stays on the way to them and between them.
    expect((['Systems', 'EndOfLife', 'NoFix', 'Maintenance'] as const).map((to) => takenAlong(to, from))).toEqual(Array(4).fill({ kind: 'image' }))
    expect(takenAlong('Systems', { page: 'Plan', params: { kind: 'app' } })).toEqual({ kind: 'app' })
    expect(takenAlong('Hosts', { page: 'Host', params: { id: 'image:shop:1' } })).toEqual({ kind: 'image' })
    expect(takenAlong('Hosts', { page: 'Host', params: { id: '1@web' } })).toEqual({})
  })
  it('list the hosts that the row of a CVE counts', () => {
    const at = (params: Params) => ({ page: 'Vulnerabilities', params, number: 1 }) as const
    expect(inList(host('a', { listed: false }), null, at({ pkg: 'libssl3' }), summary())).toBe(false)
    expect([{ critical: 'yes' }, { window: 'Friday' }, { window: 'Sunday' }].map((p) => inList(host('a', { context: { critical: true, window: 'Friday' } }), null, at(p), summary()))).toEqual([true, true, false])
  })
  it('say how they are', () => {
    const source = { read: false, stale: false, old: 0, assets: 3 }
    expect(sourceState(source, 30)).toEqual({ text: 'Up to date', late: false })
    expect(sourceState({ ...source, old: 3 }, 30)).toEqual({ text: 'No report for 30 days', late: true })
    expect(sourceState({ ...source, read: true, stale: true }, 30).late).toBe(true)
  })
  it('stand in the texts instead of Wazuh', () => {
    const fixed: DecisionRow = { id: '1', actor: 'ada', at: '2026-12-22T10:00:00Z', state: 'fixed', active: true, waiting: false, editWaiting: false, covered: 1, overdue: 0, unconfirmed: 0, confirmed: false }
    expect(noteFor(fixed, summary(trivy))?.text).toBe('waiting for Trivy')
    expect(noteFor(fixed, summary(both))?.text).toBe('waiting for the scanners')
    expect(hintFor(summary(), 'fixed')).toMatch(/^Stops the clock until Wazuh no longer reports it\. If Wazuh still/)
    expect(hintFor(summary(both), 'fixed')).toMatch(/^Stops the clock until no scanner reports it any more\. If a scanner still/)
  })
})
describe('assets', () => {
  it('are counted by kind', () => {
    expect(kindsText({ host: 1, image: 3 })).toBe('1 host and 3 images')
    expect(countKinds([{}, { kind: 'image' }, { kind: 'image' }])).toEqual({ host: 1, image: 2 })
    expect(agentSentence({ agents: null, ...trivy, kinds: { image: 2 } })).toBe('2 images from reports of Trivy.')
    const agents = { total: 2, byStatus: { active: 2 }, noData: 0, clean: 0 }
    expect(agentSentence({ agents, ...both, kinds: { host: 3, image: 1 } })).toMatch(/^2 hosts in Wazuh: 2 active\..* Only other scanners know 1 host and 1 image\.$/)
  })
  it('are missing only where nothing can come by itself', () => {
    expect(isEmpty(summary({ wazuh: false, scanners: [], hosts: 0 }))).toBe(true)
    expect(isEmpty(summary({ hosts: 0 }))).toBe(false)
  })
  it('follow the filters of the list into the panel of a CVE', () => {
    const at = (params: Record<string, string>) => ({ page: 'Vulnerabilities' as const, params, number: 1 })
    const image = host('a', { kind: 'image', scanners: ['Trivy'] })
    expect(inList(image, null, at({ scanner: 'Trivy', kind: 'image' }), summary())).toBe(true)
    expect(inList(image, null, at({ scanner: 'Wazuh' }), summary())).toBe(false)
    expect(inList(host('b', { scanners: ['Wazuh'] }), null, at({ kind: 'host' }), summary())).toBe(true)
  })
  it('are looked for by the part of the name that stays', () => {
    expect(guess('db-01.example.org')).toBe('db-01')
    expect(guess('10.0.0.5')).toBe('10.0.0.5')
    expect(guess('registry.example.org/shop/web:3.4.1')).toBe('web')
  })
})
describe('files', () => {
  const asset: Taken = { scanner: 'Trivy', kind: 'image', name: 'web:1', scanners: [], first: true, findings: 1, new: 1, gone: 0, skipped: 0 }
  it('say how far they are and how it went', () => {
    expect(progressText([{ state: 'done', assets: [asset] }, { state: 'resting', assets: [] }])).toBe('1 of 2 files uploaded.')
    expect(progressText([{ state: 'done', assets: [asset, { ...asset, refused: 'older' }] }, { state: 'failed', assets: [] }])).toBe('1 report imported, 1 report refused, 1 file not imported.')
  })
  it('explain what an incomplete report means', () => {
    expect(partialText('No sign-in.', 1)).toBe('Not complete: No sign-in. 1 finding of the last report is not in it. It stays until a complete report does not have it.')
    expect(partialText('No sign-in')).toBe('Not complete: No sign-in. Nothing counts as gone because of it.')
  })
  it('leave out the advice for scripts, for which the page has buttons', () => {
    const filtered = 'It has nothing below High. Trivy may have run with --severity. Upload all of them, or add ?complete=yes if they are really gone'
    expect(asksIfComplete(filtered)).toBe(true)
    expect(partialText(filtered, 30)).toMatch(/^Not complete: It has nothing below High\. Trivy may have run with --severity\. 30 findings/)
    const folder = 'The report only says that the folder / was scanned. Add ?name= to the address to give it a name'
    expect(asksForName(folder)).toBe(true)
    expect(withoutAdvice(folder)).toBe('The report only says that the folder / was scanned.')
  })
  it('say quietly that a scan did not sign in', () => {
    expect(signInText('Nessus did not sign in to this host')).toBe('Nessus did not sign in to this host, so it saw only what the network shows.')
    expect(signInText('Nessus did not sign in to this host', 1)).toMatch(/ 1 finding that only a scan with sign-in has seen stays\.$/)
  })
})
it('asks which image a file is about before it asks whether it is complete', () => {
  const inside = 'Only the file x.tar itself says that it is this image, so what it does not have is kept. Add ?name= to say which image it is, or ?complete=yes'
  expect([asksForName(inside), asksIfComplete(inside)]).toEqual([true, false])
  expect(withoutAdvice(inside)).not.toContain('?')
  expect(asksIfComplete('30 findings are not in it. Upload all of them, or add ?complete=yes if they are really gone.')).toBe(true)
})
