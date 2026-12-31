import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import * as api from '@/api'
import { columnsOf, readColumns, writeColumns } from '@/columnFilters'
import { filterInPlace } from '@/filters'
import { useShown, where } from '@/navigation'
import { ColumnMenu } from './ui/ColumnMenu'
import { withFilter, type ColumnFilter } from './ui/order'
import type { ListOrder } from './ui/table'

/** The menu of a heading of a list that has more pages: the server says what is in the column, and filters all pages. */
export function ListColumnMenu({ column, th, order, say, onClose }: { column: string; th: HTMLTableCellElement; order: ListOrder; say?: (text: string) => string; onClose: () => void }) {
  const { page, params } = useShown()
  const [filter, setFilter] = useState(() => readColumns(where.get().params)[column])
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  const [asked, setAsked] = useState(filter?.text ?? '')
  useEffect(() => () => clearTimeout(timer.current), [])
  const save = (next?: ColumnFilter) => filterInPlace({ columns: writeColumns(withFilter(readColumns(where.get().params), column, next)) })
  function change(next?: ColumnFilter) {
    setFilter(next)
    clearTimeout(timer.current)
    const isTyped = (next?.text ?? '') !== (filter?.text ?? '')
    const now = () => {
      setAsked(next?.text ?? '')
      save(next)
    }
    if (isTyped) timer.current = setTimeout(now, 250)
    else now()
  }
  // What is typed here narrows the values too; what is ticked does not, so that the others can still be ticked.
  const [list = '', own] = columnsOf[page] ?? []
  const others = Object.fromEntries(Object.entries(params).filter(([name]) => !['columns', 'sort', 'direction', 'check'].includes(name)))
  const columns = writeColumns(withFilter(readColumns(params), column, asked ? { text: asked } : undefined))
  const query = { ...others, ...own, column, ...(columns && { columns }) }
  const { data, error } = useQuery({ queryKey: ['column', list, query], queryFn: () => api.columnValues(list, query), placeholderData: keepPreviousData })
  return createPortal(
    <ColumnMenu th={th} values={data?.items.map((v) => [v.text, v.rows] as const)} left={data ? data.total - data.items.length : 0} problem={error ?? undefined} say={say} order={order.down == null ? undefined : { column: th.cellIndex, down: order.down }} filter={filter} onSort={(down) => { onClose(); order.sort(down) }} onFilter={change} onClose={onClose} />,
    document.body,
  )
}
