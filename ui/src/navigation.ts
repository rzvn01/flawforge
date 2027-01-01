// Going from page to page. `where` is what the address says; it changes at the click. What is on screen follows when
// everything it needs is there: src/App.tsx draws it with useDeferredValue, so the old page stays until then.
// An open CVE is a step of its own in the history, over the page it was opened from.
import { tr } from '@/lang'
import { createContext, use } from 'react'
import { createStore } from '@/lib/store'
import { signedOut } from './api'
import { isOurs, label, linkTo, readAddress, readCve, tidy, writeAddress, type Address, type PageName, type Params } from './address'
import { ask, cancelQuestion, question } from './messages'
import { closeDialog, closePanels, cvePanel, dialog, filledIn, halfWritten, type CvePanel } from './panels'
import { focusArrived, keepPlaces, newPlace, rememberSpot, scrollToSpot, spotOf, type Spot } from './places'

interface Visit extends Address {
  /** Where to scroll once the page is on screen; a missing number leaves it where it is. */
  scroll: Partial<Spot>
  /** Somebody went there, so the keyboard goes along. Not after the page was loaded. */
  went?: boolean
  /** How often something was thrown away before this visit, see pageKey in pages/Page.tsx. */
  thrown?: number
}
/**
 * On a slow computer the page that was left is still on screen when somebody is back on it already. With another number it
 * is another page, and what was thrown away does not come back with it.
 */
let thrown = 0
const top: Spot = { page: 0, list: 0 }
/** The address in the browser, without filters that are not known. */
const here = () => tidy(location.pathname + location.search)
export const where = createStore<Visit>({ ...readAddress(here()), scroll: top })

/** The rows per page belong to it: another number of rows is another list. */
export type Shown = Address & { rows: number }
const Context = createContext<Shown | null>(null)
export const ShownProvider = Context.Provider
/** The address of the page on screen, for its components. */
export function useShown() {
  const shown = use(Context)
  if (!shown) throw Error(tr('There is no page on screen'))
  return shown
}
/** Called when a visit is on screen. */
export function arrive({ scroll, went }: Visit) {
  scrollToSpot(scroll)
  if (went) focusArrived(scroll.link)
}

/** What the browser keeps for each step in its history. A step without it is new: a link, or an address typed by hand. */
interface Step {
  place: string
  /** The how manieth step it is, to tell how far Back and Forward went. */
  at: number
  /** The step before it is the same page without the CVE. */
  over?: boolean
}
let step: Step = { place: '', at: -1 }
/** The CVE in the address. It is not open yet while it loads. */
let addressed: CvePanel | null = null
const save = () => history.replaceState(step, '', writeAddress(where.get(), addressed))
function push(change: Partial<Step>) {
  leave()
  step = { place: newPlace(), at: step.at + 1, ...change }
  history.pushState(step, '', writeAddress(where.get(), addressed))
}
const leave = (link?: string) => step.place && rememberSpot(step.place, link)

/** Unsaved changes on a page: leaving it asks first, and staying keeps them. */
export const unsaved = createStore<{ page: PageName; title: string } | null>(null)
/** A small form on a page has text in it that was not sent. It is empty again after sending and when it goes away. */
export const unsent = createStore<{ page: PageName; title: string } | null>(null)
const mayLose = async (title: string, text: string, ok: string) => !!(await ask({ title, text, ok, loses: true }))
/** Asks before a comment or a ticket note in the open CVE is lost. */
export const mayLeaveCve = async () => !halfWritten() || (await mayLose(tr('Leave this CVE?'), tr('What you typed is not saved.'), tr('Leave without saving')))

/** Asks before what was filled in in the open dialog is lost. */
export const mayCloseDialog = async () => !filledIn.get() || (await mayLose(tr('Close this form?'), tr('What you filled in is not saved.'), tr('Close without saving')))

/** Something is open or unsaved that a step in the history must not take away. The answer says whether to go there after all. */
function holds(next: Address, isNew: boolean): (() => Promise<boolean>) | undefined {
  if (question.get()) {
    cancelQuestion()
    if (!isNew) return () => Promise.resolve(false)
  }
  if (dialog.get() && (!isNew || filledIn.get()))
    return async () => {
      const yes = await mayCloseDialog()
      if (yes) closeDialog()
      // Back closes the form only; what it was opened from stays.
      return yes && isNew
    }
  if (halfWritten())
    return async () => {
      const yes = await mayLeaveCve()
      if (yes) cvePanel.set(null)
      return yes
    }
  const open = unsaved.get() ?? unsent.get()
  if (open && next.page !== open.page)
    return async () => {
      const yes = await mayLose(open.title, tr('Your changes are not saved.'), tr('Leave without saving'))
      if (yes) {
        unsaved.set(null)
        unsent.set(null)
        thrown++
      }
      return yes
    }
}

/** These pages can be about hosts, images or apps alone. */
const withKinds: readonly PageName[] = ['Vulnerabilities', 'Packages', 'Hosts', 'Plan', 'Systems', 'EndOfLife', 'NoFix', 'Maintenance']
/** What the menu takes along from the page before it: the choice of hosts, images or apps. The entry of the page itself opens all of it. */
export function takenAlong(to: PageName, { page, params }: Pick<Address, 'page' | 'params'>): Params {
  const kind = page === 'Host' ? /^(image|app):/.exec(params.id ?? '')?.[1] : withKinds.includes(page) ? params.kind : undefined
  return kind && to !== page && withKinds.includes(to) ? { kind } : {}
}

let showCve: (cve: CvePanel | null) => void = (cve) => cvePanel.set(cve)
function show(next: Address, scroll: Spot, went = true) {
  closePanels()
  document.title = label(next.page) + ' - FlawForge'
  where.set({ ...next, scroll, went, thrown })
  showCve(addressed)
}
/** Goes where a link leads: a new step in the history. */
export function follow(target: string) {
  const answer = holds(readAddress(target), true)
  if (answer) {
    void answer().then((yes) => yes && follow(target))
    return
  }
  leave(target)
  // The same address once more is no new step, but the page starts again.
  const isNew = target !== here()
  step = { place: newPlace(), at: step.at + (isNew ? 1 : 0) }
  if (isNew) history.pushState(step, '', target)
  else history.replaceState(step, '', target)
  arrived(target, top)
}
/** Only the CVE over the page is another one: the page, its place and its focus stay. */
function arrived(target: string, scroll: Spot, stay = false) {
  const next = readAddress(target)
  addressed = readCve(target)
  if (writeAddress(next) === writeAddress(where.get()) && (addressed || stay)) showCve(addressed)
  else show(next, scroll)
}
/** The browser went to another step: with Back or Forward, or because something behind a # was typed over this address. */
function route() {
  const to = history.state as Step | null
  if (to?.at == null) {
    const target = here()
    // The step that the browser made for it goes; following the address makes one of our own.
    addEventListener('popstate', () => follow(target), { once: true })
    skip = true
    history.back()
    return
  }
  // The browser came back to where the page still is.
  if (skip || to.place === step.place) {
    skip = false
    return
  }
  const answer = holds(readAddress(here()), false)
  if (answer) {
    const back = step.at - to.at
    history.go(back)
    void answer().then((yes) => yes && history.go(-back))
    return
  }
  leave()
  step = to
  arrived(here(), spotOf(step.place) ?? top, true)
}
let skip = false
/** The first page: after a reload it is a step that is known already. */
function begin() {
  const to = history.state as Step | null
  step = to?.at == null ? { place: newPlace(), at: 0 } : to
  // An address with filters that are not known loses them, without a step in the history.
  const target = here()
  history.replaceState(step, '', target)
  addressed = readCve(target)
  show(readAddress(target), spotOf(step.place) ?? top, false)
}
export const go = (page: PageName, params: Params = {}) => follow(linkTo(page, params))
/** Another page of the list: a step of its own in the history. */
export function turnTo(number: number) {
  where.set({ ...where.get(), number, scroll: { list: 0 }, went: false })
  push({})
  // A CVE that is still loading belongs to the rows that go away.
  showCve(null)
}
/** Change filters or the page number without a new step in the history. */
export function correctAddress(change: Partial<Address>, scroll: Partial<Spot> = {}) {
  where.set({ ...where.get(), ...change, scroll, went: false })
  save()
}

/** The CVE lies over the page now; Back closes it. */
export function pushCve(cve: CvePanel) {
  addressed = cve
  if (cvePanel.get()) save()
  else push({ over: true })
  cvePanel.set(cve)
}
/** Another choice in the open panel. */
export function changeCve(cve: CvePanel) {
  addressed = cve
  save()
  cvePanel.set(cve)
}
/** Closed by hand: the step in the history goes too, so that Back does not open or close it once more. */
export function closeCve() {
  if (!cvePanel.get() && !addressed) return
  cvePanel.set(null)
  addressed = null
  if (step.over) history.back()
  else save()
}

/** `open` loads and opens the CVE that the address names, or closes the one that is open. */
export function startNavigation(open: typeof showCve) {
  showCve = open
  addEventListener('popstate', route)
  // Links are followed without loading everything again. With a key held down, or to another tab, they are the browser's.
  addEventListener('click', (e) => {
    const link = e.target instanceof Element ? e.target.closest<HTMLAnchorElement>('a[href]') : null
    if (!link || e.defaultPrevented || e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || link.target || link.hasAttribute('download') || link.origin !== location.origin || !isOurs(link.pathname)) return
    e.preventDefault()
    follow(link.pathname + link.search)
  })
  addEventListener('pagehide', () => {
    leave()
    keepPlaces()
  })
  // A reload or a closed tab: the browser asks before what is not saved is lost.
  addEventListener('beforeunload', (e) => {
    if (!signedOut.get() && (unsaved.get() || unsent.get() || filledIn.get() || halfWritten())) e.preventDefault()
  })
  begin()
}
