import { stop, tr } from '@/lang'
import { Check } from 'lucide-react'
import type { ComponentProps } from 'react'
import { filterBy } from '@/filters'
import { cn } from '@/lib/cn'
import { useShown } from '@/navigation'
import { num } from '@/words'
import { changeTo } from './change'

export const facetLook = 'flex h-8 w-full shrink-0 items-center gap-2.5 rounded-control px-2.5 text-left whitespace-nowrap enabled:hover:bg-hover disabled:opacity-50'
export const facetCount = 'ml-auto shrink-0 pl-2 font-figures text-muted'

/** A filter that switches on and off and combines with the others: a box to tick, unlike the status, which is one choice.
 * With a value it is one of several answers, and `off` is what stays when it is switched off. One that would list nothing
 * is disabled, but never while it is on. A count of null is one that nobody knows; without a count there is no figure. */
export function TickFilter({ name, value = 'yes', off = '', count, late, disabled, title, children, ...rest }: { name: string; value?: string; off?: string; count?: number | null; late?: boolean } & ComponentProps<'button'>) {
  const { params } = useShown()
  const on = params[name] === value
  const change = () => filterBy(changeTo(params, name, on ? off : value))
  const unusable = !on && (disabled || count === 0)
  const about = [title, count === null && !unusable && tr('How many match together with the other filters is not known')].filter(Boolean).join(stop())
  return (
    <button type="button" {...rest} disabled={unusable} title={about || undefined} data-slot="facet" data-facet={name === 'fix' && value !== 'yes' ? name + '-' + value : name} aria-pressed={on} className={cn(facetLook, on && 'font-semibold')} onClick={change}>
      <i className={cn('grid size-4 shrink-0 place-items-center rounded-[3px] border', on ? 'border-action bg-action text-action-ink' : 'border-line-strong bg-pane')}>{on && <Check className="size-3" strokeWidth={3.5} />}</i>
      <span className="min-w-0 truncate">{children}</span>
      <b className={cn(facetCount, late ? 'font-semibold text-late' : 'font-normal')}>{count === undefined ? '' : count === null ? '–' : num(count)}</b>
    </button>
  )
}
