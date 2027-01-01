import { rich } from '@/rich'
import { tr } from '@/lang'
import { ArrowDown, ArrowUp, ListFilter } from 'lucide-react'
import { Children, cloneElement, createContext, isValidElement, use, useEffect, useEffectEvent, useLayoutEffect, useRef, useState, useSyncExternalStore, type ComponentProps, type MouseEvent, type ReactElement, type ReactNode } from 'react'
import { cn } from '@/lib/cn'
import { useNarrow } from '@/lib/useNarrow'
import { useStore } from '@/lib/store'
import { correctAddress, turnTo, where } from '@/navigation'
import { cvePanel } from '@/panels'
import { Pager } from '@/parts/Pager'
import { rowChoices, rowsPerPage } from '@/preferences'
import { textOf } from './cellText'
import { ColumnMenu, counted } from './ColumnMenu'
import { clearWidths, dragColumn, fitColumn, fitColumns, forgetColumns } from './columns'
import { compareTexts, passes, type ColumnFilter, type Order } from './order'

/** Figures line up on the right and share one width per digit, so they compare at a glance. */
interface Numeric {
  numeric?: boolean
}
// The first and the last cell stand on the edges of the page or panel.
const place = 'px-(--cell) first:pl-(--edge) last:pr-(--edge) overflow-hidden text-ellipsis'
const side = (numeric?: boolean) => (numeric ? 'text-right' : 'text-left')

/** What a table tells its headings and rows. */
interface Control {
  /** It has all its rows here, so it can sort and filter them itself. */
  whole: boolean
  order?: Order
  filters: Record<number, ColumnFilter>
  /** The first click on a column of figures puts the largest first, as in the lists of the server. */
  sort: (column: number, figures?: boolean) => void
  menu: (th: HTMLTableCellElement, byList?: ListOrder) => void
  /** Why no heading of this table has a filter. */
  noFilter?: string
  fitted: () => void
}
/** The order of a list that the server sorts: a heading of it sorts all pages, also from its menu. */
export interface ListOrder {
  down?: boolean
  sort: (down?: boolean) => void
}
const Controls = createContext<Control | null>(null)
/** The row of a table that something belongs to, and whether a filter hides it, or that it is on another page. */
const RowPlace = createContext<{ id: string; hidden: boolean; away: boolean } | null>(null)
/**
 * What a table may not do by itself. 'page': it has only some of the rows, so sorting these would say something wrong.
 * 'choice': its rows can be ticked or decided on together, so none of them may be hidden behind a filter of a column.
 * 'paged': it has all rows, and the list around it turns the pages.
 * 'first': it has the first rows of a longer list, in an order that means something. Its headings only name the columns.
 */
export const Part = createContext<'page' | 'choice' | 'paged' | 'first' | undefined>(undefined)

/** What the cells of a row say, for the filters, and what they are sorted by: the value of a cell, or else its text. */
interface RowText {
  texts: string[]
  values: string[]
}
function readRow({ cells }: HTMLTableRowElement): RowText {
  const texts = [...cells].map(textOf)
  return { texts, values: texts.map((text, i) => cells[i]?.dataset.value ?? text) }
}
const isSame = (a: RowText, b?: RowText) => a.texts.join('\n') === b?.texts.join('\n') && a.values.join('\n') === b.values.join('\n')
const compareRows = (a: RowText, b: RowText, { column, down }: Order) => compareTexts(a.values[column] ?? '', b.values[column] ?? '', down)
/** A key as Children.toArray writes it. */
const rowId = (key: string) => '.$' + key.replaceAll('=', '=0').replaceAll(':', '=2')
/** With so few rows there is nothing to turn. */
const fewestRows = Math.min(...rowChoices)
const noTexts: ReadonlyMap<string, RowText> = new Map()

/**
 * Only the rows scroll; the head stays in view. Each column is as wide as its longest text, and long names are cut before
 * they push the numbers aside, see columns.ts. A table that has all its rows here sorts by a click on a heading and has a
 * filter in each, and it has pages of its own when nobody around it turns them. With `addressed` the page is in the address,
 * so that Back and a link find it again: for the one table that a page is about. It is the frame (relative) for texts that only a screen reader sees: without one they make the whole
 * page higher.
 */
export function Table({ className, children, addressed = false, show, whileFiltered, ...rest }: ComponentProps<'table'> & { /** What does not follow the filters of the headings, said while there is one. */ whileFiltered?: string; addressed?: boolean; /** The key of the row that is open: a link to it begins at its page. */ show?: string }) {
  const table = useRef<HTMLTableElement>(null)
  const narrow = useNarrow()
  const part = use(Part)
  const whole = part !== 'page' && part !== 'first'
  const turns = part === undefined
  const size = useStore(rowsPerPage)
  const { number: inAddress, params } = useStore(where)
  const [ownPage, setOwnPage] = useState(1)
  const [turned, setTurned] = useState(false)
  const turn = (n: number) => {
    setTurned(true)
    if (addressed) turnTo(n)
    else setOwnPage(n)
  }
  /** Another order or filter begins at its first page. */
  const restart = () => (addressed ? inAddress > 1 && correctAddress({ number: 1 }) : setOwnPage(1))
  const [order, setOrder] = useState<Order>()
  const [filters, setFilters] = useState<Record<number, ColumnFilter>>({})
  const [texts, setTexts] = useState(noTexts)
  const [menu, setMenu] = useState<{ th: HTMLTableCellElement; byList?: ListOrder } | null>(null)
  const open = menu?.th
  // A list of the server: another search, filter or order there, or a list that has become longer than a page, shows other
  // rows. What was chosen for the ones before would hide some of these, or order them against the arrow in the heading.
  const { sort: listSort, direction, ...narrowedBy } = params
  const orderSign = part && [listSort, direction].join()
  const rowsSign = part && JSON.stringify([part, narrowedBy])
  const [signs, setSigns] = useState([orderSign, rowsSign])
  if (signs[0] !== orderSign || signs[1] !== rowsSign) {
    setSigns([orderSign, rowsSign])
    setOrder(undefined)
    if (signs[1] !== rowsSign) setFilters({})
  }
  const [own, setOwn] = useState(false)
  const [heads, setHeads] = useState('')
  const seen = useRef('')
  const active = whole && (!!order || Object.keys(filters).length > 0 || !!open)

  const fit = () => {
    const t = table.current
    const room = t?.parentElement?.clientWidth
    if (!t || !room) return
    if (narrow) clearWidths(t)
    setOwn(!narrow && fitColumns(t, room))
  }
  const again = useEffectEvent(fit)
  // After every change: the texts are those that are drawn. It ends by itself, because the same texts change nothing.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useLayoutEffect(() => {
    const t = table.current
    if (!t) return
    // Other columns: what was chosen for the third one says nothing about them.
    const now = [...(t.tHead?.rows[0]?.cells ?? [])].map((th) => th.textContent).join('|')
    if (now !== heads) {
      setHeads(now)
      if (heads) {
        setOrder(undefined)
        setFilters({})
      }
    }
    const sign = [now, t.tBodies[0]?.rows.length, t.tBodies[0]?.textContent.length, narrow].join()
    if (sign !== seen.current) {
      seen.current = sign
      again()
    }
    if (!active) return
    const next = new Map([...(t.tBodies[0]?.rows ?? [])].flatMap((tr) => (tr.dataset.place ? [[tr.dataset.place, readRow(tr)] as const] : [])))
    const same = next.size === texts.size && [...next].every(([id, row]) => isSame(row, texts.get(id)))
    if (!same) setTexts(next)
  })
  useEffect(() => {
    const box = table.current?.parentElement
    if (!box) return
    let width = box.clientWidth
    void document.fonts.ready.then(() => again()) // another font has other widths
    const observer = new ResizeObserver(() => {
      if (box.clientWidth === width) return
      width = box.clientWidth
      again()
    })
    observer.observe(box)
    // A window of another width can show other columns while the table keeps its room, as in the panel of a finding.
    // Where the room changes too, the observer above has it.
    let frame = 0
    const resized = () => {
      cancelAnimationFrame(frame)
      frame = requestAnimationFrame(() => box.clientWidth === width && again())
    }
    addEventListener('resize', resized)
    return () => {
      observer.disconnect()
      removeEventListener('resize', resized)
      cancelAnimationFrame(frame)
    }
  }, [])

  const isBody = (part: ReactNode) => isValidElement<ComponentProps<'tbody'>>(part) && part.type === 'tbody'
  const body = whole ? Children.toArray(children).find(isBody) : undefined
  const rows = Children.toArray((body as ReactElement<ComponentProps<'tbody'>> | undefined)?.props.children).map((row, i) => {
    const id = (isValidElement(row) && row.key) || String(i)
    return { row, id, said: texts.get(id) }
  })
  if (order) rows.sort((a, b) => (a.said && b.said ? compareRows(a.said, b.said, order) : 0))
  const fits = rows.filter((r) => !r.said || passes(r.said.texts, filters))
  // Fewer rows than before, or an old link: then it is the last page.
  const shownAt = show && !turned ? fits.findIndex((r) => r.id === rowId(show)) : -1
  const page = Math.min(shownAt >= 0 ? Math.floor(shownAt / size) + 1 : addressed ? inAddress : ownPage, Math.max(1, Math.ceil(fits.length / size)))
  const here = new Set((turns ? fits.slice((page - 1) * size, page * size) : fits).map((r) => r.id))
  const all = new Set(fits.map((r) => r.id))
  const placed = rows.map(({ row, id }) => <RowPlace key={id} value={{ id, hidden: !all.has(id), away: all.has(id) && !here.has(id) }}>{row}</RowPlace>)
  const parts = Children.map(children, (part) => (whole && isBody(part) ? cloneElement(part as ReactElement<ComponentProps<'tbody'>>, {}, placed) : part))
  const filtered = Object.keys(filters).length > 0
  const shown = [...texts.values()].filter((row) => passes(row.texts, filters)).length
  const control: Control = {
    whole,
    order,
    filters,
    sort: (column, figures = false) => {
      setOrder(order?.column !== column ? { column, down: figures } : order.down === figures ? { column, down: !figures } : undefined)
      restart()
    },
    menu: (th, byList) => setMenu({ th, byList }),
    noFilter: part === 'page' ? tr('This list has more pages. The search and the filters above it cover all of them') : part === 'choice' ? tr('The search and the filters above the list decide which rows are here') : undefined,
    fitted: fit,
  }
  return (
    <>
    <div data-slot="table-scroll" className="relative min-h-0 overflow-auto">
      <Controls value={control}>
        <table {...rest} ref={table} className={cn('w-full table-fixed border-separate border-spacing-0', className)}>{parts}</table>
      </Controls>
      {(filtered || own) && (
        <p data-slot="table-state" className="sticky left-0 flex w-fit flex-wrap gap-x-4 px-(--edge) py-2 text-[13px] text-muted print:hidden">
          {filtered && <span aria-live="polite">{rich('{shown} of {size} rows match the filter.{x3}{x4}', { shown, size: texts.size, x3: part === 'paged' && ' ' + tr('The files and a saved view have all of them.'), x4: whileFiltered && ' ' + whileFiltered })}</span>}
          {filtered && <button type="button" data-action="clear-columns" className="text-action hover:underline" onClick={() => { setFilters({}); restart() }}>{tr('Clear filter')}</button>}
          {own && <button type="button" data-action="reset-columns" className="text-action hover:underline" onClick={() => { if (table.current) forgetColumns(table.current); fit() }}>{tr('Reset column widths')}</button>}
        </p>
      )}
      {menu && open && (
        <ColumnMenu
          key={open.cellIndex}
          th={open}
          values={counted([...texts.values()].sort((a, b) => compareRows(a, b, { column: open.cellIndex, down: false })).map((row) => row.texts[open.cellIndex] ?? ''))}
          order={menu.byList ? (menu.byList.down == null ? undefined : { column: open.cellIndex, down: menu.byList.down }) : order?.column === open.cellIndex ? order : undefined}
          filter={filters[open.cellIndex]}
          onSort={(down) => {
            if (menu.byList) {
              setMenu(null)
              return menu.byList.sort(down)
            }
            setOrder(down == null ? undefined : { column: open.cellIndex, down })
            restart()
          }}
          onFilter={(next) => {
            const others = Object.fromEntries(Object.entries(filters).filter(([column]) => Number(column) !== open.cellIndex))
            setFilters(next ? { ...others, [open.cellIndex]: next } : others)
            restart()
          }}
          onClose={() => setMenu(null)}
        />
      )}
    </div>
    {turns && fits.length > fewestRows && <Pager number={page} total={fits.length} onTurn={turn} />}
    </>
  )
}
export const TableHead = ({ children }: ComponentProps<'thead'>) => (
  <thead className="sticky top-0 z-1">
    <tr>{children}</tr>
  </thead>
)
/** Always in sight, pale while nothing is filtered. A phone has no room for it: the filters above a list are there. */
export const FilterButton = ({ name, filtered, off, onClick }: { name: string; filtered: boolean; off?: string; onClick: (e: MouseEvent<HTMLButtonElement>) => void }) => (
  <button type="button" data-column-filter disabled={!!off} aria-haspopup="dialog" aria-label={tr('Filter {name}', { name })} title={off ?? tr('Sort or filter by {name}', { name })} className={cn('-mx-1.25 -my-1 shrink-0 rounded-xs p-1.5 max-sm:hidden print:hidden', off ? 'cursor-not-allowed opacity-25' : 'hover:bg-hover hover:text-action focus-visible:opacity-100', !off && (filtered ? 'text-action' : 'opacity-50 group-hover/th:opacity-80'))} onClick={onClick}>
    <ListFilter aria-hidden="true" className="size-3" />
  </button>
)
/** A heading that is only words can sort; one with a box to tick, or for screen readers only, has nothing to sort by. */
function wordsIn(node: ReactNode): string | undefined {
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) {
    const all = node.filter((x) => x != null && typeof x !== 'boolean').map((x) => wordsIn(x as ReactNode))
    return all.every((x) => x != null) ? all.join('') : undefined
  }
  return undefined
}
/** Small text behind a number, always as wide, so that the numbers stay in line. A narrow screen has it for screen readers only. */
export const Tail = ({ className, ...rest }: ComponentProps<'small'>) => <small {...rest} className={cn('inline-block w-23 text-right font-text text-xs text-muted max-wide:sr-only', className)} />
/**
 * With `tail` the heading stands over the numbers and not over the text behind them.
 * On narrower screens a long heading takes a second line, so that its column can stay as narrow as its numbers.
 */
export function HeadCell({ numeric, tail, called, byList, ofList, className, children, ...rest }: ComponentProps<'th'> & Numeric & { tail?: boolean | 'short'; /** The words of a heading that sorts by itself. */ called?: string; byList?: ListOrder; /** The list filters by this column itself, on all pages. */ ofList?: { filtered: boolean; onMenu: (th: HTMLTableCellElement) => void } }) {
  const control = use(Controls), part = use(Part)
  const cell = useRef<HTMLTableCellElement>(null)
  const [at, setAt] = useState(-1)
  // eslint-disable-next-line react-hooks/exhaustive-deps -- a column before this one can come or go
  useLayoutEffect(() => setAt(cell.current?.cellIndex ?? -1))
  const words = control && part !== 'first' ? (called ?? wordsIn(children)?.trim()) : undefined
  const order = control?.order?.column === at ? control.order : undefined
  const filtered = !!control?.filters[at]
  const Arrow = order?.down ? ArrowDown : ArrowUp
  // A heading over numbers ends where they end. When it has too little room, its sign leaves the cell on the left and the
  // word stays whole: in a row that runs from the right, what does not fit goes out on the left.
  const inner = control && words ? (
    <span className={cn('group/sort inline-flex max-w-full items-center gap-1 align-middle', numeric && 'flex-row-reverse', numeric && !tail && 'flex max-w-none')}>
      {called || !control.whole ? children : <button type="button" data-column-sort className={cn('inline-flex items-center gap-0.5 hover:text-action', !(numeric && !tail) && 'min-w-0', side(numeric))} onClick={() => control.sort(at, numeric)}>
        {children}
        {order && <Arrow aria-hidden="true" className="size-3 shrink-0" />}
      </button>}
      <FilterButton name={words} off={ofList ? undefined : control.noFilter} filtered={ofList ? ofList.filtered : filtered} onClick={() => cell.current && (ofList ? ofList.onMenu(cell.current) : control.menu(cell.current, byList))} />
    </span>
  ) : (
    children
  )
  return (
    <th ref={cell} scope="col" {...rest} aria-sort={order ? (order.down ? 'descending' : 'ascending') : rest['aria-sort']} className={cn('group/th relative h-8 border-b bg-pane text-sm leading-4 font-semibold text-ink wide:whitespace-nowrap max-wide:py-1', place, 'text-clip', side(numeric), className)}>
      {tail ? <span className={tail === 'short' ? 'wide:mr-14' : 'wide:mr-23'}>{inner}</span> : inner}
      {control && (
        // Only for the mouse: the columns fit by themselves, and nothing is lost without it.
        <span
          data-resize
          aria-hidden="true"
          title={tr('Drag to change the width. Double-click to fit.')}
          className="absolute inset-y-0 right-0 w-2 cursor-col-resize touch-none after:absolute after:inset-y-1.5 after:right-0 after:w-px after:bg-line-strong after:opacity-0 group-hover/th:after:opacity-100 hover:after:w-0.5 hover:after:bg-action max-desk:hidden print:hidden"
          onPointerDown={(e) => {
            if (e.button || !cell.current) return
            e.preventDefault()
            dragColumn(cell.current, e.clientX, control.fitted)
          }}
          onDoubleClick={() => {
            if (cell.current) fitColumn(cell.current)
            control.fitted()
          }}
        />
      )}
    </th>
  )
}
/** A click for which the browser has nothing of its own to do, such as another tab. */
export const isPlain = (e: MouseEvent) => !(e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)
/** A click opens the row, also on its link; with a key held down, the link goes to another tab instead. */
export function Row({ className, onClick, ...rest }: ComponentProps<'tr'> & { 'data-cve'?: string }) {
  const at = use(RowPlace)
  const id = rest['data-cve']
  const isOpen = useSyncExternalStore(cvePanel.subscribe, () => !!id && cvePanel.get()?.id === id)
  function open(e: MouseEvent<HTMLTableRowElement>) {
    const onLink = (e.target as Element).closest('a[data-row]')
    if (onLink && !isPlain(e)) return
    if (onLink) e.preventDefault()
    onClick?.(e)
  }
  return <tr {...rest} data-place={at?.id} hidden={at?.hidden || undefined} data-away={at?.away || undefined} data-open={isOpen || undefined} aria-current={isOpen || undefined} onClick={onClick && open} className={cn('group/row hover:bg-hover [&:last-child>td]:border-b-0', onClick && 'cursor-pointer', at?.away && elsewhere, className)} />
}
/** Rows of other pages stay in the table: the columns keep their widths, sorting knows all texts, and paper has all of them. */
const elsewhere = 'not-print:hidden'
/** A row that belongs to the one above it, such as its details: it comes and goes with it. */
export function RowBelow({ className, ...rest }: ComponentProps<'tr'>) {
  const at = use(RowPlace)
  return <tr {...rest} hidden={at?.hidden || undefined} className={cn(at?.away && elsewhere, className)} />
}
/**
 * A cell is sorted by its text. Where the text does not say all, such as a time without its year or "2 days ago", it needs
 * the `value` behind it: a number, or a moment as the server writes it. An empty one comes last in both directions.
 */
export const Cell = ({ numeric, value, className, ...rest }: ComponentProps<'td'> & Numeric & { value?: string | number }) => (
  <td {...rest} data-value={value} className={cn('h-(--row) border-b border-line whitespace-nowrap max-sm:h-12', place, side(numeric), className)} />
)

/**
 * A cell over the whole width, for text that belongs to the row above it. It spans the columns that the window shows:
 * one that spans more would add columns to the table.
 */
export function WideCell({ className, ...rest }: ComponentProps<'td'>) {
  const cell = useRef<HTMLTableCellElement>(null)
  const [columns, setColumns] = useState(1)
  useLayoutEffect(() => {
    const count = () => setColumns([...(cell.current?.closest('table')?.tHead?.rows[0]?.cells ?? [])].filter((th) => getComputedStyle(th).display !== 'none').length || 1)
    count()
    // The columns depend on the room of the table, which a layout or an open finding changes as well as the window.
    const table = cell.current?.closest('table')
    if (!table) return
    const observer = new ResizeObserver(count)
    observer.observe(table)
    return () => observer.disconnect()
  }, [])
  return <td {...rest} ref={cell} colSpan={columns} className={cn('border-b border-line px-(--edge) wrap-anywhere', className)} />
}

/** A click anywhere in a row opens it, except on a box to tick, on a link and on a button with a job of its own. */
export const inRow = (open: () => void) => (e: MouseEvent) => {
  if (!(e.target as Element).closest('input, a:not([data-row]), [data-own]')) open()
}
const rowName = 'inline-block max-w-full truncate text-left align-bottom hover:text-action hover:underline'
/** The name that opens a row, where that is an address: it can be copied and opened in another tab. The keyboard reaches the row through it. */
export const RowLink = ({ className, children, ...rest }: ComponentProps<'a'>) => (
  <a data-row {...rest} className={cn(rowName, className)}>
    {children}
  </a>
)
/** The same for a row that opens something without an address. */
export const RowButton = ({ className, ...rest }: ComponentProps<'button'>) => <button type="button" {...rest} className={cn(rowName, className)} />
/** On a phone one line under the name holds what has no column there. It is often cut, so it needs its full text as title. */
export const SecondLine = ({ className, ...rest }: ComponentProps<'span'> & { title: string }) => <span data-second {...rest} className={cn('block truncate font-text text-[13px] font-normal text-muted sm:hidden', className)} />
/** What a table shows when it has no rows. */
export const NoRows = ({ children }: ComponentProps<'p'>) => <p className="px-(--edge) py-12 text-center text-muted">{children}</p>
export const noMatch = tr('No matching records. Change the search or reset the filters.')
