// The controls above a list. What they show is what is on screen; what they do goes to the address.
import { rich } from '@/rich'
import { tr } from '@/lang'
import { ArrowDown, ArrowUp, ArrowUpDown, Search, SlidersHorizontal, X } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { filterBy, filterInPlace, forgetTyped, sortBy, typedText, typeSearch, useKnown } from '@/filters'
import { columnNames, columnsOf, readColumns } from '@/columnFilters'
import { nameOf } from '@/words'
import { cn } from '@/lib/cn'
import { useShown } from '@/navigation'
import { BarFilter, type Option } from '@/pages/vulnerabilities/BarFilter'
import { ListColumnMenu } from './ListColumnMenu'
import { Button } from './ui/button'
import { Input, Select } from './ui/form'
import { HeadCell } from './ui/table'

/** What is typed goes into the address, so Back, reload and shared links keep it. */
export function SearchBox({ name = tr('Search'), hint, onType }: { name?: string; hint: string; onType?: (text: string) => void }) {
  const shown = useShown()
  const [text, setText] = useState(shown.params.q ?? '')
  const [seen, setSeen] = useState(shown)
  // Another list arrived. What was typed meanwhile stays in the box.
  if (seen !== shown) {
    setSeen(shown)
    setText(typedText() ?? shown.params.q ?? '')
  }
  useEffect(() => forgetTyped, [])
  function type(next: string) {
    setText(next)
    onType?.(next)
    typeSearch(next)
  }
  return (
    <div data-slot="search" className="relative min-w-44 flex-1 max-desk:col-span-full">
      <Search aria-hidden="true" className="absolute top-2 left-2.5 size-4 text-faint" />
      <Input type="search" className="pl-8" aria-label={name} placeholder={hint} value={text} onChange={(e) => type(e.target.value)} />
    </div>
  )
}

/** The line of filters above a list. All of them are always in sight: nobody looks for what is hidden. */
export function Filters({ className, children }: { className?: string; children: ReactNode }) {
  const { params } = useShown()
  const [open, setOpen] = useState(false)
  const set = Object.entries(params).filter(([name, value]) => value && !['q', 'sort', 'direction', 'match', 'id', 'step', 'name', 'check'].includes(name)).length
  return (
    <div data-slot="filters" data-open={open || undefined} className={cn('flex flex-wrap gap-2 px-(--edge) py-2 max-desk:grid max-desk:grid-cols-4 max-sm:grid-cols-2', !open && 'max-sm:[&>:not([data-slot=search],[data-action=phone-filters],[data-drop])]:hidden', className)}>
      {/* A phone has no room for all of them above the first row, so there one button holds them and says how many are set. */}
      <Button data-action="phone-filters" aria-expanded={open} className="order-first col-span-2 sm:hidden" onClick={() => setOpen(!open)}>{rich('{slidershorizontal}Filters{x1}', { slidershorizontal: <SlidersHorizontal />, x1: set > 0 && ` (${set})` })}</Button>
      {children}
    </div>
  )
}

type Choice = string | readonly [value: string, text: string]
interface FilterProps {
  name: string
  label: string
  options: readonly Choice[]
  /** The text for "no filter". */
  first?: string
  /** Narrow the list without a step in the history. */
  inPlace?: boolean
  /** Why there is nothing to choose. */
  unusable?: string | false
  className?: string
}
export function FilterSelect({ name, label, options, first, inPlace, unusable, className }: FilterProps) {
  const value = useKnown(name, options.map((o) => (typeof o === 'string' ? o : o[0])))
  const change = inPlace ? filterInPlace : filterBy
  return (
    <Select name={name} aria-label={label} disabled={!!unusable} title={unusable || undefined} className={cn(value && 'border-action', className)} value={value} onChange={(e) => change({ [name]: e.target.value })}>
      {first && <option value="">{first}</option>}
      {options.map((o) => {
        const [value, text] = typeof o === 'string' ? [o, o] : o
        return (
          <option key={value} value={value}>
            {text}
          </option>
        )
      })}
    </Select>
  )
}

/** Takes all filters away at once. */
export const ResetButton = ({ off, onClick }: { off: boolean; onClick: () => void }) => (
  <Button variant="link" data-action="clear" disabled={off} title={off ? tr('No filter is set') : undefined} onClick={onClick}>
    {tr('Reset')}
  </Button>
)

/** A filter without a control of its own: the button takes it away and leaves the others. */
export function DropFilter({ names, text }: { names: string[]; text: string }) {
  return (
    <Button data-drop={names.join(' ')} title={tr('Remove this filter')} onClick={() => filterBy(Object.fromEntries(names.map((name) => [name, undefined])))}>
      <span className="max-w-60 truncate">{text}</span>
      <X />
    </Button>
  )
}

/** The filters in the headings, as one more of the filters above the list: a column can be out of sight, and then its filter would be too. */
export function ColumnsFilter() {
  const { params } = useShown()
  const set = Object.keys(readColumns(params)).map((name) => columnNames[name] ?? nameOf(name))
  return set.length > 0 && <DropFilter names={['columns']} text={tr(set.length > 1 ? 'Columns: {names}' : 'Column: {names}', { names: set.join(', ') })} />
}

/** Hosts, images or apps: a choice that stays on the way through the menu, so it is easy to leave again. */
export function KindSelect({ options, unusable }: { options: readonly Option[]; unusable?: string | false }) {
  const { kind } = useShown().params
  return (
    <span className="flex gap-1 [&>select]:min-w-0 [&>select]:flex-1">
      <BarFilter name="kind" label={tr('Kind')} first={tr('All kinds')} options={options} unusable={unusable} />
      {kind && options.length > 0 && (
        <Button size="icon" data-drop="kind" aria-label={tr('Show all kinds')} title={tr('Show all kinds')} onClick={() => filterBy({ kind: undefined })}>
          <X />
        </Button>
      )}
    </span>
  )
}

/** A header that sorts the list. The arrow shows the current order; a pale one shows that the column sorts at all. */
export function SortCell({ column, name, numeric, tail, usual, say, className, title }: { /** The words of the page for what the server calls a text of this column. */ say?: (text: string) => string; column: string; name: string; numeric?: boolean; tail?: boolean; /** The list is sorted by it, the largest first, when nobody has chosen. */ usual?: boolean; className?: string; title?: string }) {
  const { page, params } = useShown()
  const { sort, direction } = params
  const [open, setOpen] = useState<HTMLTableCellElement | null>(null)
  const order = (sort ?? (usual ? column : '')) !== column ? undefined : direction === 'asc' ? 'ascending' : 'descending'
  const Arrow = order === 'ascending' ? ArrowUp : order === 'descending' ? ArrowDown : ArrowUpDown
  const byList = { down: order && order === 'descending', sort: (down?: boolean) => filterBy(down == null ? { sort: undefined, direction: undefined } : { sort: column, direction: down ? 'desc' : 'asc' }) }
  return (
    <>
    <HeadCell data-column={column} called={name} byList={byList} ofList={columnsOf[page] && { filtered: !!readColumns(params)[column], onMenu: setOpen }} numeric={numeric} tail={tail} aria-sort={order} title={title} className={cn('aria-[sort]:text-ink', className)}>
      <button type="button" data-sort={column} className={cn('group/sort inline-flex items-center gap-1 align-middle hover:text-ink', numeric && 'flex-row-reverse')} onClick={() => sortBy(column)}>
        {name}
        <Arrow className={cn('size-3 max-sm:hidden', !order && 'opacity-0 group-hover/sort:opacity-70 group-focus-visible/sort:opacity-70')} />
      </button>
    </HeadCell>
    {open && <ListColumnMenu column={column} th={open} order={byList} say={say} onClose={() => setOpen(null)} />}
    </>
  )
}
