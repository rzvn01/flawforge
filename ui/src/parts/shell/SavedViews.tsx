import { tr } from '@/lang'
import { groupHead } from '@/parts/ui/headings'
import { useQuery } from '@tanstack/react-query'
import { Bookmark, Plus, Star, X } from 'lucide-react'
import { linkTo, listKinds } from '@/address'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { ask, notify, report } from '@/messages'
import { where } from '@/navigation'
import { useMenuCollapsed } from '@/layout'
import { drawn, keepKeyboard, viewsQuery } from '@/queries'
import type { SavedView } from '@/types'
import { deleteView, saveView } from '@/views'
import { Button } from '../ui/button'
import { menuLink } from './MainMenu'

/** Any dialog closes the menu of a narrow window, and with it the button that was pressed. The keyboard goes back to what opens the menu. */
const askFromMenu: typeof ask = async (question) => {
  const answer = await ask(question)
  await drawn()
  if (document.activeElement === document.body) document.querySelector<HTMLElement>('[data-action=menu]')?.focus()
  return answer
}

async function save(views: SavedView[]) {
  const { page, params } = where.get()
  const answer = await askFromMenu({
    title: tr('Save this view'),
    text: tr('Keeps this page with its filters and order in the menu.'),
    ok: tr('Save view'),
    fields: [
      { name: 'name', label: tr('Name'), maxLength: 60 },
      { name: 'start', label: tr('Open FlawForge with this view'), type: 'checkbox' },
    ],
  })
  const name = answer?.name?.trim()
  if (!name) return
  const same = views.find((v) => v.name.toLowerCase() === name.toLowerCase())
  if (same && !(await askFromMenu({ title: tr('Replace the view "{name}"?', { name: same.name }), text: tr('It then opens this page with the filters of now. The page and the filters that it has are gone.'), ok: tr('Replace view') }))) return
  await saveView({ name, path: linkTo(page, params), start: !!answer?.start }, views)
  notify(tr('View saved'))
}
async function remove({ id, name }: SavedView) {
  if (await askFromMenu({ title: tr('Delete the view "{name}"?', { name }), ok: tr('Delete view') })) await keepKeyboard(() => deleteView(id))
}

/** The same beside the list itself, where the filters are. */
export function SaveViewButton() {
  const { data } = useQuery(viewsQuery)
  return (
    <Button data-action="saveview-here" title={tr('Keeps this list with its filters and order under Saved views in the menu')} onClick={() => void save(data?.items ?? []).catch(report)}>
      <Bookmark />
      {tr('Save view')}
    </Button>
  )
}

export function SavedViews() {
  const { data } = useQuery(viewsQuery)
  const [collapsed] = useMenuCollapsed()
  const canSave = !!listKinds[useStore(where).page]
  const views = data?.items ?? []
  return (
    <div data-slot="views" className={cn('flex shrink-0 flex-col gap-px', collapsed && 'desk:hidden')}>
      <p className={cn('px-2.5 pb-1', groupHead)}>{tr('Saved views')}</p>
      {views.map((v) => (
        <span key={v.id} data-slot="view" className="group/view relative flex min-w-0">
          <a className={cn(menuLink, 'min-w-0 flex-1 pr-7')} href={v.path} title={v.name + (v.start ? ' ' + tr('(opens at start)') : '')}>
            {v.start ? <Star /> : <Bookmark />}
            <span className="max-w-44 truncate">{v.name}</span>
          </a>
          <button type="button" data-delview={v.name} className="absolute inset-y-0 right-1 px-1 text-muted desk:opacity-0 group-hover/view:opacity-100 hover:text-ink focus-visible:opacity-100" aria-label={tr('Delete the view {name}', { name: v.name })} title={tr('Delete this view')} onClick={() => void remove(v).catch(report)}>
            <X className="size-3.5" />
          </button>
        </span>
      ))}
      <button type="button" data-action="saveview" disabled={!canSave} title={canSave ? undefined : tr('Only a page with a list can be saved as a view')} className={cn(menuLink, 'disabled:opacity-45 disabled:hover:bg-transparent')} onClick={() => void save(views).catch(report)}>
        <Plus />
        {tr('Save this view')}
      </button>
    </div>
  )
}
