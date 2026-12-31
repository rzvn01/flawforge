import { describe, expect, it } from 'vitest'
import { connectionsLine, connectionState, shownValue, typedValue, valueText } from './connections'
import { whenFixed } from './scanners'
import { summary } from './test/data'

const at = '2026-12-22T10:30:00.000Z'
const ok = { state: 'ok', running: false, configured: false } as const

describe('the state of a connection', () => {
  it('is in words', () => {
    expect(connectionState(ok)).toEqual({ text: 'Connected' })
    expect(connectionState({ ...ok, running: true }).text).toBe('Being read')
    expect(connectionState({ ...ok, state: 'problem', since: at })).toMatchObject({ bad: true, text: expect.stringMatching(/^Cannot be read since /) as string })
    expect(connectionState({ ...ok, state: 'paused', running: true }).text).toBe('Paused')
    expect(connectionState({ ...ok, state: 'new' }).text).toBe('Not read yet')
  })
})
describe('the line on top', () => {
  const line = (...names: string[]) => connectionsLine({ connections: 4, synced: at, failing: names.map((name) => ({ name, since: at })) })
  it('says when all are fine', () => expect(line()).toMatchObject({ bad: false, text: expect.stringMatching(/^Synced /) as string }))
  it('names the one that fails', () => expect(line('Harbor')).toMatchObject({ bad: true, text: expect.stringMatching(/^Harbor could not be read since /) as string }))
  it('counts several', () => expect(line('Harbor', 'Office').text).toBe('2 of 4 connections cannot be read'))
  it('knows one that never worked', () => expect(connectionsLine({ connections: 1, failing: [{ name: 'Harbor', since: '' }] }).text).toBe('Harbor cannot be read'))
  it('says nothing wrong before the first read', () => expect(connectionsLine({ connections: 1, failing: [] }).text).toBe('Not read yet'))
})
describe('values', () => {
  it('go to the server as what they are', () => {
    expect(typedValue('number', ' 30 ')).toBe(30)
    expect(typedValue('list', 'shop\n ops, x\n')).toEqual(['shop', 'ops', 'x'])
    expect([typedValue('text', ' a '), typedValue('text', ' '), typedValue('list', ' \n')]).toEqual(['a', null, null])
  })
  it('are text on the page', () => {
    expect([valueText(null), valueText([]), valueText(true), valueText(['a', 'b']), valueText(5), valueText('-----BEGIN CERTIFICATE-----x')]).toEqual(['nothing', 'nothing', 'on', 'a, b', '5', 'a certificate'])
    expect(shownValue(['a', 'b'])).toBe('a\nb')
  })
})
it('says when a fix counts, with Wazuh alone as before', () => {
  expect(whenFixed(summary(), 24)).toBe('A fix counts once Wazuh has not reported the finding for 24 hours and its package is there in a fixed version.')
  expect(whenFixed(summary({ scanners: ['Wazuh', 'Trivy'] }), 24)).toMatch(/^A fix in Wazuh counts once it has .*, in other scanners/)
  expect(whenFixed(summary({ wazuh: false, scanners: ['Trivy'] }), 24)).not.toMatch(/Wazuh/)
})
