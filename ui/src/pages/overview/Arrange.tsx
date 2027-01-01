// Arranging the blocks of Overview. Everything works with buttons, and a block can be dragged by its bar as well.
import { tr } from '@/lang'
import { useQuery } from '@tanstack/react-query'
import { ArrowLeft, ArrowRight, GripVertical, MoveHorizontal, X } from 'lucide-react'
import { useState } from 'react'
import * as api from '@/api'
import { isClosedBlock } from '@/closed'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { chooseLook, readLook, shownLook } from '@/looks'
import { ask, notify, report } from '@/messages'
import { Button } from '@/parts/ui/button'
import { whyNotAdmin } from '@/parts/whyOff'
import { Select } from '@/parts/ui/form'
import { drawn, refresh, useData, viewsQuery } from '@/queries'
import type { SavedView } from '@/types'
import { moved, names, toText, usualWidth, viewOf, type Block, type Name, type Own, type Width } from './blocks'
import { canBeBlock } from './more'

const widthNames = { 1: tr('Narrow'), 2: tr('Medium#width'), 3: tr('Full width') } as const
function titleOf(name: Name, views: SavedView[]) {
  const id = viewOf(name)
  return id ? (views.find((v) => v.id === id)?.name ?? tr('Saved view')) : names[name as Own]
}

/** Every change shows at once and is kept with the account. `said` is for screen readers. */
export function useArrangement(blocks: Block[]) {
  const [said, setSaid] = useState('')
  const [dragged, setDragged] = useState<{ name: Name; title: string } | null>(null)
  function save(next: Block[], text: string) {
    void chooseLook({ overview: toText(next) })
    setSaid(text)
  }
  return {
    said,
    dragged,
    drag: setDragged,
    move: (name: Name, to: number, title: string) => {
      const from = blocks.findIndex((b) => b.name === name)
      if (from < 0 || to < 0 || to >= blocks.length || to === from) return
      save(moved(blocks, from, to), tr('{title} is now {x2} of {length}', { title, x2: to + 1, length: blocks.length }))
    },
    resize: (name: Name, width: Width) => save(blocks.map((b) => (b.name === name ? { name, width } : b)), widthNames[width]),
    hide: (name: Name, title: string) => save(blocks.filter((b) => b.name !== name), tr('{title} is hidden', { title })),
    add: (name: Name, title: string) => save([{ name, width: usualWidth(name) }, ...blocks], tr('{title} is now first', { title })),
  }
}
type Arrangement = ReturnType<typeof useArrangement>

/** The bar over a block: its place, its width, and the way to hide it. */
export function Tools({ block: { name, width }, blocks, arrangement }: { block: Block; blocks: Block[]; arrangement: Arrangement }) {
  const views = useQuery(viewsQuery).data?.items ?? []
  const title = titleOf(name, views)
  const at = blocks.findIndex((b) => b.name === name)
  const { dragged, drag, move, resize, hide } = arrangement
  function step(by: number, button: HTMLElement) {
    move(name, at + by, title)
    // The block goes elsewhere on the page, and the keyboard with it. At the end the button cannot go on.
    void drawn().then(() => {
      button.focus()
      button.scrollIntoView({ block: 'nearest' })
    })
  }
  return (
    // The mouse drags it; the buttons in it do the same for everybody else.
    // eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions
    <div
      role="group"
      aria-label={title}
      data-slot="tools"
      draggable
      className={cn('mb-1 flex min-w-0 cursor-grab items-center gap-0.5 rounded-control border border-dashed border-line-strong bg-raised pr-1 pl-1.5', dragged && dragged.name !== name && 'border-action')}
      onDragStart={(e) => {
        e.dataTransfer.effectAllowed = 'move'
        e.dataTransfer.setData('text/plain', title)
        drag({ name, title })
      }}
      onDragEnd={() => drag(null)}
      onDragOver={(e) => dragged && e.preventDefault()}
      onDrop={(e) => {
        e.preventDefault()
        if (dragged) move(dragged.name, at, dragged.title)
        drag(null)
      }}
    >
      <GripVertical aria-hidden="true" className="size-4 shrink-0 text-faint" />
      <strong className="mr-auto min-w-0 py-1 text-[13px] leading-4 font-semibold wrap-anywhere">{title}</strong>
      <Button variant="ghost" size="small" data-move="back" aria-label={tr('Move {title} back', { title })} title={tr('Move back')} aria-disabled={at === 0 || undefined} onClick={(e) => step(-1, e.currentTarget)}>
        <ArrowLeft />
      </Button>
      <Button variant="ghost" size="small" data-move="on" aria-label={tr('Move {title} on', { title })} title={tr('Move on')} aria-disabled={at === blocks.length - 1 || undefined} onClick={(e) => step(1, e.currentTarget)}>
        <ArrowRight />
      </Button>
      {/* The browser's own list, with a sign in place of its text: the room is for the title. */}
      <span title={tr('Width: {x1}', { x1: widthNames[width] })} className="relative grid h-7 w-8 shrink-0 place-items-center rounded-control text-muted hover:bg-hover hover:text-ink has-focus-visible:outline-2 has-focus-visible:outline-action">
        <MoveHorizontal aria-hidden="true" className="size-4" strokeWidth={1.8} />
        <select aria-label={tr('Width of {title}', { title })} className="absolute inset-0 w-full opacity-0" value={width} onChange={(e) => resize(name, Number(e.target.value) as Width)}>
          {([1, 2, 3] as const).map((w) => <option key={w} value={w} className="bg-pane text-ink">{widthNames[w]}</option>)}
        </select>
      </span>
      <Button
        variant="ghost"
        size="small"
        data-hide={name}
        aria-label={tr('Hide {title}', { title })}
        title={tr('Hide')}
        onClick={() => {
          hide(name, title)
          // Its button is gone: go on with what can be added.
          void drawn().then(() => document.querySelector<HTMLElement>('[name=add-block]')?.focus())
        }}
      >
        <X />
      </Button>
    </div>
  )
}

/** Blocks to add, the way back, and for administrators what new people get. */
export function ArrangeBar({ blocks, arrangement }: { blocks: Block[]; arrangement: Arrangement }) {
  const { user, demo } = useData()
  const { own, overview } = useStore(shownLook)
  const views = useQuery(viewsQuery).data?.items ?? []
  const notForAll = whyNotAdmin({ user, demo }, tr('set the default for everyone')) ?? (own.overview && own.overview === overview ? undefined : tr('Arrange the overview first'))
  const has = new Set(blocks.map((b) => b.name))
  const others = (Object.keys(names) as Own[]).filter((name) => !has.has(name) && !isClosedBlock(user, name))
  const otherViews = views.filter((v) => canBeBlock(v) && !has.has(`view=${v.id}`))
  async function setForAll() {
    const shared = blocks.filter((b) => !viewOf(b.name))
    const left = blocks.length - shared.length
    const text = tr('Everyone who has not arranged Overview sees it like this.{x1}', { x1: (left ? ' ' + tr('Saved views belong to you alone, so they are left out.') : '') })
    if (!(await ask({ title: tr('Set this as the default?'), text, ok: tr('Set as default') }))) return
    const { values, revision } = await api.settings()
    await api.saveSettings({ appearance: { ...values.appearance, overview: toText(shared) } }, revision)
    await readLook()
    await refresh()
    notify(tr('Saved as the default overview'))
  }
  return (
    <div data-slot="arrange" className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t px-(--edge) py-2.5">
      <Select
        name="add-block"
        aria-label={tr('Add a block')}
        value=""
        onChange={(e) => {
          const name = e.target.value as Name
          arrangement.add(name, titleOf(name, views))
        }}
      >
        <option value="">{tr('Add a block…')}</option>
        {others.map((name) => <option key={name} value={name}>{names[name]}</option>)}
        {otherViews.length > 0 && (
          <optgroup label={tr('Saved views')}>
            {otherViews.map((v) => <option key={v.id} value={'view=' + v.id}>{v.name}</option>)}
          </optgroup>
        )}
      </Select>
      <p className="text-[13px] text-muted">{tr('Drag a block by its bar, or use its buttons. Every change is kept for you at once.')}</p>
      <p role="status" className="sr-only">{arrangement.said}</p>
      <span className="ml-auto flex gap-4">
        <Button variant="link" data-action="reset-overview" disabled={!own.overview} title={own.overview ? undefined : tr('You use the default')} onClick={() => void chooseLook({ overview: null })}>{tr('Use the default')}</Button>
        <Button variant="link" data-action="overview-for-all" disabled={!!notForAll} title={notForAll} onClick={() => void setForAll().catch(report)}>{tr('Set as default')}</Button>
      </span>
    </div>
  )
}
