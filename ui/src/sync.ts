// The server looks at Wazuh every few minutes. What is on screen belongs to one inventory: newer data waits for a click
// on Show, and comes with the next page or list that somebody opens, so that nothing moves under the mouse. Only a pause
// of the decisions and its end are shown without a click. One small question a minute finds out; while a read is
// running, or was asked for with Sync, the question comes more often.
import { tr } from '@/lang'
import { useQuery } from '@tanstack/react-query'
import { useEffect, useEffectEvent } from 'react'
import { placeOfKeyboard } from '@/lib/keyboard'
import { createStore, useStore } from '@/lib/store'
import * as api from './api'
import type { PageName } from './address'
import { notify, notifyFailed, report } from './messages'
import { where } from './navigation'
import { openDialogs } from './parts/ui/dialog'
import { client, drawn, forgetOld, ofInventory, refresh, summaryQuery, syncQuery, useData } from './queries'
import type { Summary, SyncState } from './types'

/** Times are texts that sort. Another replica may answer that is a moment behind, so "not the same" is not enough. */
export const isNewer = (now: Pick<SyncState, 'updated'>, shown: Pick<Summary, 'updated'>) => now.updated > shown.updated

/** Somebody pressed Sync: what the server said then (null until it did), and how often it was not reading since. */
interface Asked {
  before: Pick<SyncState, 'checked' | 'updated' | 'synced' | 'problem'> | null
  idle: number
}
const asked = createStore<Asked | null>(null)

/** How a Sync ended: with new data, without, or not at all. Null while it goes on. */
export function endOfSync(now: SyncState, shown: Pick<Summary, 'updated' | 'live'>, { before, idle }: Asked) {
  if (!before || now.reading) return null
  if (now.problem && now.problem.at !== before.problem?.at) return 'failed'
  // Its data may be on screen already, with a page that was opened in the meantime.
  if (now.checked > before.checked || (now.synced ?? now.checked) > (before.synced ?? before.checked)) return isNewer(now, shown) || isNewer(now, before) ? 'data' : 'nothing'
  // Another replica may have done the reading; this one takes over its result a few seconds later.
  return idle >= (shown.live ? 8 : 3) ? 'failed' : null
}

let running: Promise<void> | null = null
async function show(text?: string) {
  running ??= refresh().finally(() => (running = null))
  try {
    await running
    if (text) notify(text)
  } catch (e) {
    report(e)
  }
}
/** Show was pressed. The button goes away, so the keyboard moves on to the page. */
export async function showNews() {
  const back = placeOfKeyboard()
  await show()
  await drawn()
  back()
}

/** Somebody may be filling something in. */
const isForm = (page: PageName) => page === 'Settings' || page === 'Password'
let followed = ''
/**
 * What was just opened came from the inventory the server has now. When that is a newer one than on the rest of the
 * page, the rest follows. Once for each inventory: the next answer may come from a replica that is behind.
 */
async function follow() {
  const now = await api.syncState().catch(() => null)
  const shown = client.getQueryData(summaryQuery.queryKey)
  if (!now || !shown || !isNewer(now, shown) || now.updated === followed || openDialogs.get().length || isForm(where.get().page)) return
  followed = now.updated
  await show()
}
/** Everything on a page belongs to one inventory. This sees to it whenever another page, list or filter is opened. */
export function keepTogether() {
  where.subscribe(() => {
    forgetOld()
    const now = client.getQueryData(syncQuery.queryKey)
    const shown = client.getQueryData(summaryQuery.queryKey)
    if (now && shown && isNewer(now, shown)) void show()
  })
  let timer: ReturnType<typeof setTimeout> | undefined
  client.getQueryCache().subscribe((e) => {
    // The first answer for something, not one that was read again.
    if (e.type !== 'updated' || e.action.type !== 'success' || e.query.state.dataUpdateCount !== 1 || !ofInventory(e.query)) return
    clearTimeout(timer)
    timer = setTimeout(() => void follow(), 100)
  })
}

/**
 * The later answer counts, but the newest data stays known: the answers can come from different replicas or change places
 * on the way, and one that does not know the newest data yet must not hide it.
 */
export const latest = <T extends Pick<SyncState, 'updated'>>(later: T, earlier: T | undefined): T => (earlier && earlier.updated > later.updated ? { ...later, updated: earlier.updated } : later)

/** The state of the data as the server last told it, with the summary or on its own. */
function useLatest(): SyncState {
  const { sync, stale } = useData()
  const { dataUpdatedAt: summaryAt } = useQuery({ ...summaryQuery, enabled: false })
  const { data: now, dataUpdatedAt } = useQuery({ ...syncQuery, enabled: false })
  const told = { ...sync, stale }
  return now && dataUpdatedAt >= summaryAt ? latest(now, told) : latest(told, now)
}
/** Whether a read is running, here or elsewhere, when Wazuh was last looked at, what cannot be read, and whether there is newer data. */
export function useSync() {
  const data = useData()
  const waiting = useStore(asked) != null
  const now = useLatest()
  return { reading: waiting || now.reading, unfinished: now.unfinished, checked: now.checked, next: now.next, newer: isNewer(now, data), connections: now.connections, failing: now.failing, synced: now.synced, missing: now.missing, problem: now.problem, wazuh: now.wazuh }
}

const every = ({ live }: Summary, now: SyncState | undefined, waiting: boolean) => (now?.reading || waiting ? (live ? 4000 : 300) : 60_000)
/** Asks while the tab is visible. The answer says whether to tell a screen reader about newer data: once, and not under a dialog. */
export function useNews(page: PageName) {
  const data = useData()
  const waiting = useStore(asked) != null
  const covered = useStore(openDialogs).length > 0
  const busy = covered || isForm(page)
  const { data: answer, dataUpdatedAt } = useQuery({ ...syncQuery, refetchInterval: (query) => every(data, query.state.data, waiting), refetchOnWindowFocus: 'always' })
  const now = useLatest()
  const newer = isNewer(now, data)

  const onAnswer = useEffectEvent((state: SyncState) => {
    const sync = asked.get()
    if (!sync) return
    const end = endOfSync(state, data, sync)
    asked.set(end ? null : { ...sync, idle: state.reading ? 0 : sync.idle + 1 })
    if (end === 'nothing') notify(state.wazuh && state.connections < 2 ? tr('Nothing changed in Wazuh since the last look') : tr('Nothing changed since the last look'))
    else if (end === 'failed') notifyFailed(state.problem ? tr('Wazuh still cannot be read') : tr('No new data. The last read did not finish; it is tried again by itself.'))
    // Under a dialog the button beside the time shows it afterwards.
    else if (end === 'data' && !busy) void show(tr('New data loaded'))
  })
  useEffect(() => {
    if (answer) onAnswer(answer)
    // Every answer counts, also one that says the same as the last.
  }, [answer, dataUpdatedAt])

  const pause = (now.stale !== data.stale || !now.missing !== !data.sync.missing) && !busy && !waiting
  useEffect(() => {
    if (pause) void show()
  }, [pause, dataUpdatedAt])

  const told = useStore(announced)
  useEffect(() => {
    if (!newer) announced.set(false)
    else if (!covered) announced.set(true)
  }, [newer, covered])
  return told
}
const announced = createStore(false)

export async function startSync() {
  if (asked.get()) return
  asked.set({ before: null, idle: 0 })
  try {
    asked.set({ before: await api.sync(), idle: 0 })
    await client.invalidateQueries({ queryKey: syncQuery.queryKey })
  } catch (e) {
    asked.set(null)
    report(e)
  }
}
