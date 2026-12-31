// Sorting and filtering a table that has all its rows on the page, by what its cells say.
import { levels } from '@/words'

export interface Order {
  column: number
  down: boolean
}
export interface ColumnFilter {
  /** Part of the text. */
  text: string
  /** Only these texts; nothing means all. */
  only?: string[]
  /** None of these: what comes later stays in the list. */
  not?: string[]
}

const months = 'jan feb mar apr may jun jul aug sep oct nov dec'.split(' ')
/** What a text is worth: numbers and dates by their size, severities by their weight. */
export function worth(text: string): number | string {
  const plain = text.trim()
  if (!plain || plain === '–') return ''
  // A moment as the server writes it, which a cell gives as its value.
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:/.test(plain)) return Date.parse(plain)
  const day = /^(\d{1,2}) ([A-Z][a-z]{2}) (\d{4})/.exec(plain)
  if (day) return Date.UTC(Number(day[3]), months.indexOf((day[2] ?? '').toLowerCase()), Number(day[1]))
  const level = (levels as readonly string[]).indexOf(plain.toLowerCase().split(/[\s,]/)[0] ?? '')
  if (level >= 0) return level
  // "24 of 40", "1,203", "55%", but not a version such as 2.17 or 8.0.4
  const n = /^(-?\d{1,3}(?:,\d{3})+|-?\d+)(\.\d)?(?=$|%|\s)/.exec(plain)
  return n ? Number(n[0].replaceAll(',', '')) : plain.toLowerCase()
}
const words = new Intl.Collator('en', { numeric: true })
/** Empty cells come last in both directions. */
export function compareTexts(a: string, b: string, down: boolean) {
  const x = worth(a), y = worth(b)
  if (x === '' || y === '') return Number(x === '') - Number(y === '')
  const order = typeof x === 'number' && typeof y === 'number' ? x - y : words.compare(a.trim(), b.trim())
  return down ? -order : order
}
/** Tells whether a cell has a text, or is a figure as large or small as asked for: ">= 9". internal/columns does the same for the lists of the server. */
export function hasText(cell: string, asked: string) {
  const text = asked.trim().toLowerCase()
  const [, sign, limit = ''] = /^(>=|<=|>|<)\s*([\d,]+(?:\.\d+)?)%?$/.exec(text) ?? []
  if (!sign) return cell.toLowerCase().includes(text)
  const n = /^[\d,]+(?:\.\d+)?(?=%?$)/.exec(cell.trim())
  if (!n) return false
  const a = Number(n[0].replaceAll(',', '')), b = Number(limit.replaceAll(',', ''))
  return sign === '>=' ? a >= b : sign === '<=' ? a <= b : sign === '>' ? a > b : a < b
}
/** The filters of a list that filters its rows by itself, by the names of its columns. */
export type ColumnFilters<Column extends string> = Partial<Record<Column, ColumnFilter>>
export const passes = (texts: string[], filters: Record<number, ColumnFilter>) =>
  Object.entries(filters).every(([column, { text, only, not }]) => {
    const cell = texts[Number(column)] ?? ''
    return hasText(cell, text) && (!only || only.includes(cell)) && !not?.includes(cell)
  })
export const hasFilters = (filters: ColumnFilters<string>) => Object.keys(filters).length > 0
/** The rows that pass the filters of all columns. */
export function filterRows<Row, Column extends string>(rows: Row[], filters: ColumnFilters<Column>, textOf: (column: Column, row: Row) => string) {
  const set = Object.entries(filters) as [Column, ColumnFilter][]
  return rows.filter((row) => set.every(([column, filter]) => passes([textOf(column, row)], { 0: filter })))
}
/** Without a filter the column has none any more. */
export function withFilter<Column extends string>(filters: ColumnFilters<Column>, column: Column, filter?: ColumnFilter): ColumnFilters<Column> {
  const others = Object.fromEntries(Object.entries(filters).filter(([name]) => name !== column)) as ColumnFilters<Column>
  return filter ? { ...others, [column]: filter } : others
}
