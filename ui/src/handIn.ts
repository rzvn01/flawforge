// Reports of scanners on their way to the server, one after the other. They live outside of the page: somebody can go on
// working while they are sent, and finds the results on the page "Hand in a report".
import { many, tr } from '@/lang'
import * as api from './api'
import type { ReportNames } from './api'
import { createStore } from './lib/store'
import { refresh, sourcesQuery, client } from './queries'
import type { Taken } from './types'
import { messageOf } from './words'

export interface Sent {
  key: number
  file: File
  names: ReportNames
  /** "reading": it has arrived, and the server works on it. "resting": the server takes no more for a minute. */
  state: 'waiting' | 'sending' | 'reading' | 'resting' | 'done' | 'failed'
  /** How much of it is sent, from 0 to 1. */
  part: number
  assets: Taken[]
  error?: string
  /** The report itself is the problem: sending it again changes nothing. */
  final?: boolean
}
export const sent = createStore<Sent[]>([])
const change = (key: number, now: Partial<Sent>) => sent.set(sent.get().map((s) => (s.key === key ? { ...s, ...now } : s)))
export const isUnderWay = ({ state }: Pick<Sent, 'state'>) => state !== 'done' && state !== 'failed'

/** "2 of 5 files handed in." and, in the end, how it went. */
export function progressText(files: Pick<Sent, 'state' | 'assets'>[]) {
  const ended = files.filter((s) => !isUnderWay(s))
  if (ended.length < files.length) return many(files.length, '{length} of {n} file uploaded.', '{length} of {n} files uploaded.', { length: ended.length })
  const taken = ended.flatMap((s) => s.assets).filter((a) => !a.refused).length
  const failed = ended.filter((s) => s.state === 'failed').length
  const refused = ended.flatMap((s) => s.assets).filter((a) => a.refused).length
  const parts = [taken && many(taken, '{n} report imported', '{n} reports imported'), refused && many(refused, '{n} report refused', '{n} reports refused'), failed && many(failed, '{n} file not imported', '{n} files not imported')]
  return parts.filter(Boolean).join(', ') + '.'
}

const largest = 32_000_000
const rest = 61_000
const pause = (ms: number) => new Promise((done) => setTimeout(done, ms))
/** Sends one file. When the server has had enough of this person for a minute, it goes on after that minute. */
async function send({ key, file, names }: Sent) {
  if (file.size > largest) throw new api.FileError(tr('This file is larger than 32 MB. Compress it with gzip, or make one report for each image or host.'))
  for (let tries = 1; ; tries++) {
    change(key, { state: 'sending', part: 0 })
    try {
      return await api.uploadReport(file, names, (part) => change(key, part < 1 ? { part } : { part, state: 'reading' }))
    } catch (e) {
      if (!(e instanceof api.TooManyError) || tries === 4) throw e
      change(key, { state: 'resting' })
      await pause(rest)
    }
  }
}
let running = false
async function work() {
  if (running) return
  running = true
  let taken = false
  for (let next; (next = sent.get().find((s) => s.state === 'waiting')); ) {
    const { key } = next
    try {
      const { assets } = await send(next)
      taken = true
      change(key, { state: 'done', assets })
    } catch (e) {
      change(key, { state: 'failed', error: messageOf(e), final: e instanceof api.FileError })
    }
  }
  running = false
  if (!taken) return
  // The figures of every page follow. When that fails, the next page that is opened reads them.
  await refresh().catch(() => client.invalidateQueries({ queryKey: sourcesQuery.queryKey }).catch(() => undefined))
}
let last = 0
export function handIn(files: File[], names: ReportNames) {
  const added = files.map((file): Sent => ({ key: ++last, file, names, state: 'waiting', part: 0, assets: [] }))
  // What was handed in before gives way when something new comes, unless it is still under way.
  sent.set([...(running ? sent.get() : []), ...added])
  void work()
}
/** The same file once more, with what the person added. */
export function handInAgain({ key, names }: Sent, added: Partial<ReportNames> = {}) {
  change(key, { state: 'waiting', error: undefined, final: undefined, part: 0, assets: [], names: { ...names, ...added } })
  void work()
}
// A reload or a closed tab would break the upload off.
addEventListener('beforeunload', (e) => {
  if (running) e.preventDefault()
})
