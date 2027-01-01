import { rich } from '@/rich'
import { tr } from '@/lang'
import { ArrowDown, ArrowUp } from 'lucide-react'
import { useLayoutEffect, useRef } from 'react'
import { cn } from '@/lib/cn'
import { num } from '@/words'
import { Input } from './form'
import { hasText, type ColumnFilter, type Order } from './order'

const mostValues = 200
/** Each text once, in the order in which it comes first, with its number of rows. */
export function counted(texts: string[]) {
  const count = new Map<string, number>()
  for (const text of texts) count.set(text, (count.get(text) ?? 0) + 1)
  return [...count]
}
const line = 'flex h-8 w-full items-center gap-2 rounded-control px-2 text-left hover:bg-hover'

/**
 * The menu of a heading, as in a spreadsheet: sort, a part of the text, and the values to keep, which come in their order.
 * It gets the keyboard, because in the document it stands behind all rows. The browser gives it back when the menu closes.
 */
export function ColumnMenu({ th, values, left = 0, problem, say = (text) => text, order, filter, onSort, onFilter, onClose }: { th: HTMLTableCellElement; /** Each text with its number of rows; nothing while they are asked for. */ values?: readonly (readonly [text: string, rows: number])[]; /** So many more texts than these there are. */ left?: number; problem?: Error; /** The words of the page for a text. */ say?: (text: string) => string; order?: Order; filter?: ColumnFilter; onSort: (down?: boolean) => void; onFilter: (next?: ColumnFilter) => void; onClose: () => void }) {
  const box = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => {
    const menu = box.current
    if (!menu) return
    const { left, bottom } = th.getBoundingClientRect()
    menu.style.left = Math.max(8, Math.min(left, innerWidth - 264)) + 'px'
    menu.style.top = Math.min(bottom + 2, innerHeight - 200) + 'px'
    menu.style.maxHeight = Math.max(190, innerHeight - bottom - 12) + 'px'
    if (!menu.matches(':popover-open')) menu.showPopover()
    menu.querySelector('button')?.focus()
  }, [th])
  const text = filter?.text ?? ''
  const { only, not = [] } = filter ?? {}
  const fitting = (values ?? []).filter(([v]) => hasText(v, text))
  const isFigures = !!values?.length && values.every(([v]) => !v || /^[\d.,]+%?$/.test(v))
  const listed = fitting.slice(0, mostValues)
  const more = left + fitting.length - listed.length
  const set = (next: ColumnFilter) => onFilter(next.text || next.only || next.not?.length ? next : undefined)
  const turn = (list: string[], value: string) => (list.includes(value) ? list.filter((v) => v !== value) : [...list, value])
  // From "all of them" one is taken out, from "none" one is put in: so the rest needs no list, however long it is.
  const tick = (value: string) => set(only ? { text, only: turn(only, value) } : { text, not: turn(not, value) })
  return (
    <div ref={box} popover="auto" role="dialog" aria-label={tr('Sort and filter')} data-slot="column-menu" onToggle={(e) => e.newState === 'closed' && onClose()} className="fixed m-0 flex-col gap-1 rounded-card border bg-raised p-2 text-sm font-normal text-ink shadow-lg open:flex w-64">
      <button type="button" data-sort-up aria-pressed={order && !order.down} className={cn(line, 'aria-pressed:font-semibold aria-pressed:text-action')} onClick={() => onSort(order && !order.down ? undefined : false)}>
        <ArrowUp className="size-4" />{' '}{tr('Sort ascending')}
      </button>
      <button type="button" data-sort-down aria-pressed={order?.down} className={cn(line, 'aria-pressed:font-semibold aria-pressed:text-action')} onClick={() => onSort(order?.down ? undefined : true)}>
        <ArrowDown className="size-4" />{' '}{tr('Sort descending')}
      </button>
      <Input type="text" aria-label={tr('Filter this column')} placeholder={isFigures ? tr('A part of it, or >= 9') : tr('Filter this column')} className="mt-1 shrink-0" value={text} onChange={(e) => set({ text: e.target.value, only })} />
      <div className="min-h-0 overflow-auto">
        {problem ? <p className="px-2 py-1 text-late">{problem.message}</p> : !values ? <p className="px-2 py-1 text-muted">{tr('Loading…')}</p> : !listed.length && <p className="px-2 py-1 text-muted">{tr('Nothing has this text.')}</p>}
        {listed.map(([v, rows]) => (
          <span key={v} className="group/value relative flex shrink-0">
          <label className={cn(line, 'min-w-0 cursor-pointer pr-14')}>
            <input type="checkbox" checked={only ? only.includes(v) : !not.includes(v)} onChange={() => tick(v)} />
            <span className="min-w-0 flex-1 truncate" title={say(v)}>{v ? say(v) : tr('(empty)')}</span>
            <span className="font-figures text-muted">{num(rows)}</span>
          </label>
          <button type="button" data-only aria-label={tr('Only {x1}', { x1: say(v) || 'empty' })} className="absolute inset-y-0 right-1 px-1 text-xs text-action hover:underline" onClick={() => set({ text, only: [v] })}>{tr('Only')}</button>
          </span>
        ))}
        {more > 0 && <p className="px-2 py-1 text-xs text-muted">{rich('and {more} more. Type a part of the text to find them.', { more: num(more) })}</p>}
      </div>
      <div className="flex justify-between border-t pt-1">
        <button type="button" className="px-2 py-1 text-action hover:underline" onClick={() => onFilter({ text, only: only?.length === 0 ? undefined : [] })}>{only?.length === 0 ? tr('Select all') : tr('Select none')}</button>
        <button type="button" className="px-2 py-1 text-action hover:underline" onClick={() => onFilter(undefined)}>{tr('Clear filter')}</button>
      </div>
    </div>
  )
}
