import { rich } from '@/rich'
import { tr } from '@/lang'
import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight, type LucideIcon } from 'lucide-react'
import { Fragment, useState } from 'react'
import { useStore } from '@/lib/store'
import { rowChoices, rowsPerPage, setRowsPerPage } from '@/preferences'
import { num } from '@/words'
import { Button } from './ui/button'
import { Input, Select } from './ui/form'

interface Props {
  /** The page on screen, counted from 1. */
  number: number
  /** The page already asked for while it is on its way: the next click counts from there. */
  asked?: number
  total: number
  onTurn: (number: number) => void
}
/** One pager for every list: first, previous, nearby pages, next, last, jump to a page, rows per page. */
export function Pager({ number, asked = number, total, onTurn }: Props) {
  const [wanted, setWanted] = useState({ number, text: String(number) })
  if (wanted.number !== number) setWanted({ number, text: String(number) })
  const rows = useStore(rowsPerPage)
  const pages = Math.max(1, Math.ceil(total / rows))
  const first = (number - 1) * rows
  const askedFirst = (asked - 1) * rows
  const near = [...new Set([1, ...[-2, -1, 0, 1, 2].map((n) => number + n), pages])].filter((p) => p >= 1 && p <= pages).sort((a, b) => a - b)
  const step = (to: number, name: string, Icon: LucideIcon) => (
    <Button variant="ghost" size="icon" className="size-7" aria-label={name} title={name} disabled={to < 1 || to > pages || to === number} onClick={() => onTurn(to)}>
      <Icon />
    </Button>
  )
  function jump() {
    const to = Math.min(pages, Math.max(1, parseInt(wanted.text) || 1))
    if (to !== asked) onTurn(to)
  }
  return (
    <nav data-slot="pager" aria-label={tr('Pages')} className="flex shrink-0 flex-wrap items-center gap-x-5 gap-y-1.5 border-t px-(--edge) py-1.5 text-[13px] text-muted print:hidden">
      <small className="mr-auto font-figures text-[13px]">{rich('{x1}–{x2} of {total}', { x1: num(total ? first + 1 : 0), x2: num(Math.min(total, first + rows)), total: num(total) })}</small>
      {pages > 1 && (
        <div className="flex items-center gap-px">
          {step(1, tr('First page'), ChevronsLeft)}
          {step(number - 1, tr('Previous page'), ChevronLeft)}
          {near.map((p, i) => (
            <Fragment key={p}>
              {i > 0 && p - (near[i - 1] ?? 0) > 1 && <span aria-hidden="true" className="px-1 max-sm:hidden">…</span>}
              <Button
                variant="ghost"
                size="small"
                className="min-w-7 font-figures text-ink aria-[current=page]:bg-action-soft aria-[current=page]:font-bold max-sm:not-aria-[current=page]:hidden"
                aria-current={p === number ? 'page' : undefined}
                aria-label={tr('Page {p}', { p })}
                onClick={() => onTurn(p)}
              >
                {num(p)}
              </Button>
            </Fragment>
          ))}
          {step(number + 1, tr('Next page'), ChevronRight)}
          {step(pages, tr('Last page'), ChevronsRight)}
        </div>
      )}
      <div className="flex items-center gap-3">
        {pages > 7 && (
          <form
            className="contents"
            onSubmit={(e) => {
              e.preventDefault()
              jump()
            }}
          >
            <label className="flex items-center gap-1.5">
              {tr('Page')}
              <Input data-jump type="number" inputMode="numeric" min={1} max={pages} className="h-7 w-16" value={wanted.text} onChange={(e) => setWanted({ number, text: e.target.value })} onBlur={jump} />
            </label>
          </form>
        )}
        <label className="flex items-center gap-1.5">{rich('Rows{select}', { select: <Select
            data-size
            className="h-7"
            value={rows}
            onChange={(e) => {
              const next = Number(e.target.value)
              setRowsPerPage(next)
              // The first row on screen stays on screen.
              onTurn(Math.floor(askedFirst / next) + 1)
            }}
          >
            {rowChoices.map((n) => (
              <option key={n}>{n}</option>
            ))}
          </Select> })}</label>
      </div>
    </nav>
  )
}
