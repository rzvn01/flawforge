// The choices of this browser: rows per page, width of the menu. A browser without storage just forgets them. How the
// pages look belongs to the person, see looks.ts.
import { createStore } from '@/lib/store'

function remember(key: string, value: string) {
  try {
    localStorage.setItem(key, value)
  } catch {
    // Private windows can refuse storage.
  }
}
function remembered(key: string) {
  try {
    return localStorage.getItem(key)
  } catch {
    return null
  }
}

export const rowChoices = [10, 15, 25, 50, 100, 200, 500]
const savedRows = Number(remembered('rows'))
export const rowsPerPage = createStore(rowChoices.includes(savedRows) ? savedRows : 25)
export function setRowsPerPage(n: number) {
  remember('rows', String(n))
  rowsPerPage.set(n)
}

/** The keys of the workbench. */
export const keysOn = createStore(remembered('keys') !== 'off')
export function setKeysOn(on: boolean) {
  remember('keys', on ? 'on' : 'off')
  keysOn.set(on)
}

/** The menu of the workbench starts as icons only: its room belongs to the list and the finding. */
export const benchMenuCollapsed = createStore(remembered('nav-workbench') !== 'open')
export function toggleBenchMenu() {
  const next = !benchMenuCollapsed.get()
  remember('nav-workbench', next ? 'collapsed' : 'open')
  benchMenuCollapsed.set(next)
}
export const menuCollapsed = createStore(remembered('nav') === 'collapsed')
export function toggleMenu() {
  const next = !menuCollapsed.get()
  remember('nav', next ? 'collapsed' : 'open')
  menuCollapsed.set(next)
}
