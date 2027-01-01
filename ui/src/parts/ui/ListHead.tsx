// Sorting and filtering by column for a list whose table has only the rows of one page: the list does it, for all pages.
import { rich } from '@/rich'
import { tr } from '@/lang'
import { ArrowDown, ArrowUp } from 'lucide-react'
import { useState, type ComponentProps } from 'react'
import { cn } from '@/lib/cn'
import { num } from '@/words'
import { ColumnMenu, counted } from './ColumnMenu'
import type { ColumnFilter, ColumnFilters, Order } from './order'
import { FilterButton, HeadCell } from './table'

export interface ColumnList<Column extends string> {
  order?: Pick<Order, 'down'> & { column: Column }
  filters: ColumnFilters<Column>
  /** Without `down` the list has its usual order again. */
  sortBy: (column: Column, down?: boolean) => void
  filterBy: (column: Column, filter?: ColumnFilter) => void
  /** What the rows say in a column, in its order, to choose from. */
  valuesOf: (column: Column) => string[]
}

/** What each heading needs, and the menu of the one that is open. */
export function useListHeads<Column extends string>(list: ColumnList<Column>) {
  const [open, setOpen] = useState<{ column: Column; th: HTMLTableCellElement }>()
  const orderOf = (column: Column) => (list.order?.column === column ? list.order : undefined)
  const head = (column: Column) => ({
    order: orderOf(column),
    filtered: !!list.filters[column],
    onSort: (down?: boolean) => list.sortBy(column, down),
    onMenu: (th: HTMLTableCellElement) => setOpen({ column, th }),
  })
  const order = open && orderOf(open.column)
  const menu = open && (
    <ColumnMenu
      key={open.column}
      th={open.th}
      values={counted(list.valuesOf(open.column))}
      order={order && { column: open.th.cellIndex, down: order.down }}
      filter={list.filters[open.column]}
      onSort={(down) => list.sortBy(open.column, down)}
      onFilter={(filter) => list.filterBy(open.column, filter)}
      onClose={() => setOpen(undefined)}
    />
  )
  return { head, menu }
}

interface Props extends Pick<ComponentProps<typeof HeadCell>, 'numeric' | 'tail' | 'className'> {
  name: string
  order?: Pick<Order, 'down'>
  filtered: boolean
  onSort: (down?: boolean) => void
  onMenu: (th: HTMLTableCellElement) => void
  /** The first click puts the largest first. The third one brings back the usual order. */
  largestFirst?: boolean
}
export function ListHead({ name, order, filtered, largestFirst = false, onSort, onMenu, numeric, tail, className }: Props) {
  const Arrow = order?.down ? ArrowDown : ArrowUp
  const next = !order ? largestFirst : order.down === largestFirst ? !largestFirst : undefined
  return (
    <HeadCell numeric={numeric} tail={tail} className={className} aria-sort={order && (order.down ? 'descending' : 'ascending')}>
      <span className={cn('inline-flex max-w-full items-center gap-1 align-middle', numeric && 'flex-row-reverse', numeric && !tail && 'flex max-w-none')}>
        <button type="button" data-column-sort className={cn('inline-flex items-center gap-0.5 hover:text-action', numeric ? 'text-right' : 'text-left', !(numeric && !tail) && 'min-w-0')} onClick={() => onSort(next)}>
          {name}
          {order && <Arrow aria-hidden="true" className="size-3 shrink-0" />}
        </button>
        <FilterButton name={name} filtered={filtered} onClick={(e) => { const th = e.currentTarget.closest('th'); if (th) onMenu(th) }} />
      </span>
    </HeadCell>
  )
}

/** Under the rows while a column is filtered: how many are left, and the way back. */
export const FilterState = ({ rows, of, onClear }: { rows: number; of: number; onClear: () => void }) => (
  <p data-slot="table-state" className="flex flex-wrap gap-x-4 px-(--edge) py-2 text-[13px] text-muted print:hidden">
    <span aria-live="polite">{rich('{rows} of {of} rows match the filter.', { rows: num(rows), of: num(of) })}</span>
    <button type="button" data-action="clear-columns" className="text-action hover:underline" onClick={onClear}>{tr('Clear filter')}</button>
  </p>
)
