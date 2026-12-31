// Where each page in the browser history was scrolled to, so that Back and a reload return to the same row.

/** How far the page and its list are scrolled. */
export interface Spot {
  page: number
  list: number
  /** The link that led away from there: the keyboard returns to it. */
  link?: string
}
const places = new Map<string, Spot>(kept())
function kept() {
  try {
    return JSON.parse(sessionStorage.getItem('places') ?? '[]') as [string, Spot][]
  } catch {
    return []
  }
}
/** Before the page goes away: the next one reads it again after a reload. */
export function keepPlaces() {
  try {
    sessionStorage.setItem('places', JSON.stringify([...places].slice(-50)))
  } catch {
    // Private windows can refuse storage.
  }
}
export const newPlace = () => 'p' + Date.now() + Math.random()
export const spotOf = (place = '') => places.get(place)

/** Where the page is to be scrolled to as soon as it is high enough, and the way to stop waiting for that. */
let awaited: { spot: Partial<Spot>; stop: () => void } | null = null

const listOnScreen = () => document.querySelector('#results [data-slot=table-scroll]')
/** On a desktop the page scrolls inside this element, on a small screen with the window. */
const mainOnScreen = () => document.querySelector('main')
export function rememberSpot(place: string, link?: string) {
  // A page that is left before it was all there keeps the place it was waiting for.
  const { page = pageAt(), list = listOnScreen()?.scrollTop ?? 0 } = awaited?.spot ?? {}
  places.set(place, { page, list, link: link ?? places.get(place)?.link })
}
const pageAt = () => mainOnScreen()?.scrollTop || scrollY
/**
 * After another page has arrived the keyboard would be nowhere: the row or button that had it is gone. It goes on with
 * the link one came from, or with the heading. A control that is still there keeps it, such as the one of the menu.
 */
export function focusArrived(link?: string) {
  const now = document.activeElement
  const main = mainOnScreen()
  if (!main || (now && now !== document.body && now !== main) || document.querySelector('dialog[open]')) return
  const from = link && [...main.querySelectorAll<HTMLElement>('a[href]')].find((a) => a.getAttribute('href') === link)
  ;(from || main.querySelector<HTMLElement>('h1'))?.focus({ preventScroll: true })
}
/** Any of these says that somebody has taken over: from then on the page stays under the hand. */
const byHand = ['wheel', 'touchstart', 'pointerdown', 'keydown'] as const
/**
 * A missing number leaves that part where it is. After a reload the page can still be empty or short: then it is scrolled
 * again whenever something was added to it, until it is where it was.
 */
export function scrollToSpot(spot: Partial<Spot>) {
  if (spot.page == null && spot.list == null) return
  awaited?.stop()
  if (scrolled(spot)) return
  const observer = new MutationObserver(() => scrolled(spot) && stop())
  const timer = setTimeout(stop, 30_000)
  function stop() {
    observer.disconnect()
    clearTimeout(timer)
    for (const name of byHand) removeEventListener(name, stop, true)
    awaited = null
  }
  observer.observe(document.body, { childList: true, subtree: true })
  for (const name of byHand) addEventListener(name, stop, true)
  awaited = { spot, stop }
}
/** Scrolls as far as it goes, and says whether that was all the way. */
function scrolled({ page, list }: Partial<Spot>) {
  if (page != null) {
    scrollTo(0, page)
    mainOnScreen()?.scrollTo(0, page)
  }
  if (list != null) listOnScreen()?.scrollTo(0, list)
  // The browser rounds.
  return (!page || pageAt() > page - 2) && (!list || (listOnScreen()?.scrollTop ?? 0) > list - 2)
}
