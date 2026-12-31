import { QueryObserver } from '@tanstack/react-query'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { correctAddress } from './navigation'
import { client, hostQuery, infoQuery, refresh, summaryQuery, syncQuery, teamsQuery } from './queries'
import { endOfSync, isNewer, keepTogether, latest } from './sync'
import { summary } from './test/data'
import type { SyncState } from './types'

const data = summary()
const { checked, updated } = data.sync
const later = '2026-12-22T10:45:00.000Z'
const now = (change: Partial<SyncState> = {}): SyncState => ({ ...data.sync, ...change })

describe('newer data', () => {
  it('has a later time than what is on screen', () => {
    expect(isNewer(now({ updated: later }), data)).toBe(true)
    expect(isNewer(now(), data)).toBe(false)
  })
  it('is not what a replica that is behind says', () => expect(isNewer(now({ updated: '2026-12-22T09:59:59.999Z' }), data)).toBe(false))
  it('is not only another look at Wazuh', () => expect(isNewer(now({ checked: later }), data)).toBe(false))
  it('stays known when a later answer does not know it yet', () => {
    expect(latest(now({ checked: later }), now({ updated: later }))).toEqual(now({ checked: later, updated: later }))
    expect(latest(now({ updated: later }), now())).toEqual(now({ updated: later }))
    expect(latest(now(), undefined)).toEqual(now())
  })
})
describe('a Sync', () => {
  const asked = { before: { checked, updated }, idle: 0 }
  it('goes on until Wazuh was looked at and nothing is read any more', () => {
    expect(endOfSync(now(), data, asked)).toBeNull()
    expect(endOfSync(now({ reading: true }), data, { ...asked, idle: 99 })).toBeNull()
    expect(endOfSync(now({ checked: later, updated: later, reading: true }), data, asked)).toBeNull()
  })
  it('ends with new data or without', () => {
    expect(endOfSync(now({ checked: later, updated: later }), data, asked)).toBe('data')
    expect(endOfSync(now({ checked: later }), data, asked)).toBe('nothing')
  })
  it('brought new data also when a page that was opened meanwhile shows it already', () => expect(endOfSync(now({ checked: later, updated: later }), { ...data, updated: later }, asked)).toBe('data'))
  it('does not end with an answer from before the server took it', () => expect(endOfSync(now({ checked: later, updated: later }), data, { before: null, idle: 0 })).toBeNull())
  it('failed when nobody reads and nothing comes, after waiting for the other replicas', () => {
    expect(endOfSync(now(), data, { ...asked, idle: 2 })).toBeNull()
    expect(endOfSync(now(), data, { ...asked, idle: 3 })).toBe('failed')
    expect(endOfSync(now(), { ...data, live: true }, { ...asked, idle: 3 })).toBeNull()
    expect(endOfSync(now(), { ...data, live: true }, { ...asked, idle: 8 })).toBe('failed')
  })
})

describe('what is on screen', () => {
  const server = { updated }
  const reads = { summary: 0, teams: 0 }
  let leave: (() => void)[] = []
  const watch = () => {
    leave.push(new QueryObserver(client, summaryQuery).subscribe(() => undefined), new QueryObserver(client, teamsQuery).subscribe(() => undefined))
    return vi.advanceTimersByTimeAsync(500)
  }
  beforeAll(keepTogether)
  beforeEach(async () => {
    vi.useFakeTimers()
    client.clear()
    server.updated = updated
    vi.stubGlobal('fetch', (url: string) => {
      const kind = url.replace(/^\/api\/v1\/|\?.*/g, '').replace(/^hosts\/.*/, 'host')
      if (kind === 'summary' || kind === 'teams') reads[kind]++
      const answers: Record<string, unknown> = { summary: summary({ updated: server.updated }), teams: { days: 30, total: 0, items: [] }, host: { id: 'h1' }, sync: now({ updated: server.updated }) }
      return Promise.resolve(Response.json(answers[kind]))
    })
    correctAddress({ page: 'Teams' })
    await watch()
    reads.summary = reads.teams = 0
  })
  afterEach(() => {
    for (const stop of leave) stop()
    leave = []
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })
  it('is not read again by itself: not after a while, not on a second look, not when the window comes back', async () => {
    server.updated = later
    await vi.advanceTimersByTimeAsync(120_000)
    document.dispatchEvent(new Event('visibilitychange', { bubbles: true }))
    await watch()
    await client.query({ ...syncQuery, staleTime: 0 })
    await vi.advanceTimersByTimeAsync(1000)
    expect(reads).toEqual({ summary: 0, teams: 0 })
  })
  it('comes along when another page is opened and newer data is known', async () => {
    server.updated = later
    await client.query({ ...syncQuery, staleTime: 0 })
    correctAddress({ page: 'Host' })
    await vi.advanceTimersByTimeAsync(500)
    expect(client.getQueryData(summaryQuery.queryKey)?.updated).toBe(later)
  })
  it('comes along when what was opened turns out to be newer', async () => {
    server.updated = later
    correctAddress({ page: 'Host' })
    await client.query(hostQuery('h1'))
    expect(reads.summary).toBe(0)
    await vi.advanceTimersByTimeAsync(500)
    expect(reads.summary).toBe(1)
    expect(client.getQueryData(summaryQuery.queryKey)?.updated).toBe(later)
  })
  it('stays on a page where somebody fills something in', async () => {
    server.updated = later
    correctAddress({ page: 'Settings' })
    await client.query(hostQuery('h1'))
    await vi.advanceTimersByTimeAsync(500)
    expect(reads.summary).toBe(0)
  })
})
it('asks again what the scanners say about the open CVE when there is new data, and not after a decision', async () => {
  client.clear()
  let at = data.updated, asked = 0
  const about = new QueryObserver(client, { ...infoQuery('CVE-2026-1'), queryFn: () => ({ info: null, installed: {}, n: ++asked }) })
  const shown = new QueryObserver(client, { ...summaryQuery, queryFn: () => ({ ...data, updated: at }) })
  const stop = [about.subscribe(() => undefined), shown.subscribe(() => undefined)]
  await vi.waitFor(() => expect([asked, shown.getCurrentResult().isSuccess]).toEqual([1, true]))
  await refresh()
  expect(asked).toBe(1)
  at = later
  await refresh()
  await vi.waitFor(() => expect(asked).toBe(2))
  stop.forEach((f) => f())
})
