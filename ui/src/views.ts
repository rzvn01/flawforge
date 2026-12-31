// This person's saved filter sets: a named page with its filters. One can open at start, and so can any other page.
import * as api from './api'
import { linkTo } from './address'
import { client, viewsQuery } from './queries'
import type { SavedView, Views } from './types'

/** The address to start with when the app is opened without one. */
export async function startAddress() {
  const views = await client.query(viewsQuery).catch(() => null)
  return views?.items.find((v) => v.start)?.path ?? views?.startPage ?? undefined
}
const readAgain = () => client.invalidateQueries({ queryKey: viewsQuery.queryKey })
/** Another view under a name that is there already takes its place. */
export async function saveView(view: Omit<SavedView, 'id'>, views: SavedView[]) {
  const before = views.find((v) => v.name === view.name)
  await (before ? api.changeView(before.id, { path: view.path, start: view.start }) : api.addView(view))
  await readAgain()
}
export const deleteView = async (id: string) => {
  await api.deleteView(id)
  await readAgain()
}

/** What opens first, as "page:/teams" or "view:<ID>". */
export function startChoice(views: Pick<Views, 'items' | 'startPage'> | undefined) {
  const start = views?.items.find((v) => v.start)
  return start ? 'view:' + start.id : 'page:' + (views?.startPage ?? linkTo('Overview'))
}
export async function chooseStart(choice: string) {
  const what = choice.slice(5)
  await (choice.startsWith('view:') ? api.changeView(what, { start: true }) : api.setStartPage(what))
  await readAgain()
}
