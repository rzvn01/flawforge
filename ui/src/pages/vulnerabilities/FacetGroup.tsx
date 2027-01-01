import { many, tr } from '@/lang'
import { groupHead, sectionHead } from '@/parts/ui/headings'
import { ChevronDown, PanelLeftClose, PanelLeftOpen } from 'lucide-react'
import type { ReactNode } from 'react'
import { cn } from '@/lib/cn'
import { createStore, useStore } from '@/lib/store'
import { useShown } from '@/navigation'

// Which groups are folded, and whether the whole column is, in this browser.
const place = 'flawforge.filters'
function kept(): string[] {
  try {
    const list: unknown = JSON.parse(localStorage.getItem(place) ?? '[]')
    return Array.isArray(list) ? list.filter((x) => typeof x === 'string') : []
  } catch {
    return []
  }
}
const folded = createStore(kept())
function toggle(name: string) {
  const now = folded.get()
  folded.set(now.includes(name) ? now.filter((x) => x !== name) : [...now, name])
  try {
    localStorage.setItem(place, JSON.stringify(folded.get()))
  } catch {
    // Without a place to keep it, it holds until the page is loaded again.
  }
}
const column = 'all'

/** How many of these filters are set. A filter that nobody sees must not narrow the list in silence. */
const useSet = (names: string[]) => {
  const { params } = useShown()
  return names.filter((name) => params[name]).length
}
const SetCount = ({ n }: { n: number }) => (n ? <b data-slot="set-count" className="rounded-xs bg-action-soft px-1 font-figures text-xs font-semibold text-action" title={many(n, '{n} filter set here', '{n} filters set here')}>{n}</b> : null)

/** Some filters under a heading that folds them. */
export function FacetGroup({ slot, title, names, children }: { slot: string; title: string; /** The filters in it. */ names: string[]; children: ReactNode }) {
  const closed = useStore(folded).includes(slot)
  const n = useSet(names)
  return (
    <div data-slot={slot} className="flex min-w-0 flex-col">
      <h2 className={cn('flex font-text', groupHead)}>
        <button type="button" data-action="fold" aria-expanded={!closed} className="mb-1 flex h-6 flex-1 items-center gap-2 rounded-control px-2.5 text-left hover:bg-hover" onClick={() => toggle(slot)}>
          {title}
          {closed && <SetCount n={n} />}
          <ChevronDown aria-hidden="true" className={cn('ml-auto size-3.5 text-faint', closed && '-rotate-90')} />
        </button>
      </h2>
      {!closed && children}
    </div>
  )
}

const all = ['kev', 'overdue', 'mine', 'fix', 'taken', 'state', 'unconfirmed', 'unreported', 'why']
/** The column of filters beside the list. It folds to a narrow strip, which says how many filters are set. */
export function FacetColumn({ children }: { children: ReactNode }) {
  const closed = useStore(folded).includes(column)
  const n = useSet(all)
  const Icon = closed ? PanelLeftOpen : PanelLeftClose
  return (
    <section data-slot="facets" data-folded={closed || undefined} aria-label={tr('Filters')} className={cn('flex shrink-0 flex-col gap-4 overflow-auto border-r py-3 max-desk:hidden', closed ? 'w-11 items-center px-1.5' : 'w-70 px-2.5')}>
      <button type="button" data-action="filters" aria-expanded={!closed} title={closed ? tr('Show the filters') : tr('Hide the filters')} aria-label={closed ? tr('Show the filters') : tr('Hide the filters')} className={cn('flex h-8 shrink-0 items-center gap-2 rounded-control text-muted hover:bg-hover hover:text-ink', closed ? 'w-8 justify-center' : cn('px-2.5', sectionHead))} onClick={() => toggle(column)}>
        {!closed && tr('Filters')}
        <Icon aria-hidden="true" className={cn('size-4', !closed && 'ml-auto')} />
      </button>
      {closed ? <SetCount n={n} /> : children}
    </section>
  )
}
