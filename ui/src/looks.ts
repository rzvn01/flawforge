// How the pages look: what the person chose, and for the rest what the administrator set for everybody. It stands in
// the attributes of <html>, where the server writes it into the page and public/theme.js reads it.
import { languages, tr } from '@/lang'
import { useSyncExternalStore } from 'react'
import * as api from './api'
import { createStore, useStore } from './lib/store'
import { report } from './messages'
import { client, lookQuery } from './queries'
import type { CurrentLook, Look } from './types'

export type Choice = Exclude<keyof Look, 'overview'>
const ofBrowser = ['auto', tr('As in the browser')] as const
// English needs no pack.
const packs = import.meta.glob('./lang/*.json')
type Choices = readonly (readonly [value: string, name: string, about?: string])[]
/** What there is to choose. The blocks of Overview are arranged on that page. */
export const choices = {
  mode: [['light', tr('Light')], ['dark', tr('Dark')], ['system', tr('System'), tr('Follows your computer')]],
  look: [
    ['flawforge', 'FlawForge', tr('White and green')],
    ['blue', tr('Clear blue'), tr('White and blue, tables as grids')],
    ['contrast', tr('High contrast'), tr('Strong text and lines, and shapes beside colours')],
    ['quiet', tr('Quiet grey'), tr('For long hours: only what is urgent has a colour')],
  ],
  language: [ofBrowser, ...Object.entries(languages).filter(([code]) => code === 'en' || `./lang/${code}.json` in packs)],
  density: [['compact', tr('Compact'), tr('As much as possible in view')], ['comfortable', tr('Comfortable'), tr('Larger rows and text')]],
  // The same words as in config.Layouts.
  layout: [
    ['classic', tr('Classic'), tr('A menu on the left, and a CVE opens in a panel over the page')],
    ['dashboard', tr('Dashboard'), tr('A bar at the top, the menu behind a button, and the full width for data')],
    ['workbench', tr('Workbench'), tr('The list and the open finding side by side, and a key for each decision. For wide screens')],
  ],
} satisfies Record<Choice, Choices> as Record<Choice, Choices>

const page = document.documentElement.dataset
const names = ['look', 'mode', 'density', 'layout', 'language', 'overview'] as const
interface Shown extends Look {
  /** What the person chose. */
  own: Partial<Look>
  organization: string
  logo: string
}
const read = (): Shown => {
  const now: Look = { look: page.look ?? 'flawforge', mode: page.mode ?? 'system', density: page.density ?? 'compact', layout: page.layout ?? 'classic', language: page.language ?? 'auto', overview: page.overview ?? '' }
  const own = (page.chosen ?? '').split(' ')
  return { ...now, own: Object.fromEntries(names.filter((name) => own.includes(name)).map((name) => [name, now[name]])), organization: page.organization ?? '', logo: page.logo ?? '' }
}
export const shownLook = createStore(read())

const followSystem = (changed: () => void) => {
  const system = matchMedia('(prefers-color-scheme: dark)')
  system.addEventListener('change', changed)
  return () => system.removeEventListener('change', changed)
}
/** Whether the page is dark, whoever or whatever decided that. */
export function useDark() {
  useStore(shownLook)
  return useSyncExternalStore(followSystem, () => page.theme === 'dark')
}

function write(attributes: Partial<Record<string, string>>) {
  for (const [name, value] of Object.entries(attributes))
    if (value) page[name] = value
    else Reflect.deleteProperty(page, name)
  applyLook()
  shownLook.set(read())
}
function show({ own, everyone, logo }: CurrentLook) {
  const chosen = names.filter((name) => own[name])
  write({ ...everyone, ...Object.fromEntries(chosen.map((name) => [name, own[name]])), chosen: chosen.join(' '), logo: logo ?? '' })
}

/** One request after the other, so that the last choice is the one that stays. */
let sending = Promise.resolve()
let latest = 0
/**
 * The server takes 30 changes a minute from a person, and decisions are among them. Whoever moves blocks quickly must not
 * use them up: after ten choices in a minute, only the last one of the next seconds is sent.
 */
let sent: number[] = []
const enough = 10
const pause = () => new Promise((done) => setTimeout(done, 6000))
/** What is on screen and was not sent yet. A page that closes sends it without waiting for anything. */
let unsent: Partial<Look> | null = null
addEventListener('pagehide', () => {
  if (unsent) void api.chooseLook(unsent).catch(() => undefined)
  unsent = null
})
/** The page changes at once. Null goes back to what everybody has. */
export function chooseLook(change: Partial<Record<keyof Look, string | null>>) {
  const before = shownLook.get().own
  const own = Object.fromEntries(Object.entries({ ...before, ...change }).filter(([, value]) => value)) as Partial<Look>
  write({ ...own, chosen: Object.keys(own).join(' ') })
  const mine = ++latest
  unsent = own
  sending = sending.then(async () => {
    // A later choice has everything of this one.
    if (mine !== latest) return
    sent = sent.filter((at) => at > Date.now() - 60_000)
    if (sent.length >= enough) await pause()
    if (mine !== latest) return
    sent.push(Date.now())
    unsent = null
    try {
      const now = await api.chooseLook(own)
      client.setQueryData(lookQuery.queryKey, now)
      if (mine === latest) show(now)
      // The texts are made when a page loads.
      if ('language' in change) location.reload()
    } catch (e) {
      if (mine === latest) await readLook().catch(() => undefined)
      report(e)
    }
  })
  return sending
}
/** Asks the server again, after the administrator changed something. */
export async function readLook() {
  show(await client.query({ ...lookQuery, staleTime: 0 }))
}

/** Shows a look or a layout without keeping it. The answer puts back what is still as this set it. */
export function tryOn(change: Partial<Record<Choice, string>>): () => void {
  const before = Object.fromEntries(Object.keys(change).map((name) => [name, page[name]]))
  write(change)
  return () => write(Object.fromEntries(Object.entries(change).filter(([name, value]) => page[name] === value).map(([name]) => [name, before[name]])))
}
