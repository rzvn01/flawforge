import { tr } from '@/lang'
import { createContext, use, useEffect, useRef, type KeyboardEvent, type ReactNode } from 'react'
import { useLayout } from '@/layout'
import { cn } from '@/lib/cn'
import { correctAddress, useShown } from '@/navigation'
import { tabList, tabLook } from './tabs'

interface Part {
  name: string
  title: string
}
interface Parts {
  parts: Part[]
  /** The part on screen; without one, all of them follow each other. */
  current?: string
  choose: (name: string) => void
}
const Context = createContext<Parts>({ parts: [], choose: () => undefined })

/**
 * A page of several parts. They follow each other, and in the dashboard layout each is a tab. The others stay where they
 * are, unseen: what was typed or ticked there is kept, and nothing is asked for that the page does not ask for anyway.
 */
export function PageParts({ parts, children }: { parts: Part[]; children: ReactNode }) {
  const { part: chosen } = useShown()
  const tabs = useLayout() === 'dashboard'
  // The first one is the page itself, so its address stays as it is in the other layouts.
  const choose = (name: string) => correctAddress({ part: name === parts[0]?.name ? undefined : name })
  // A link to a tab, in a layout without tabs, shows where that part begins.
  const arrived = useRef(false)
  useEffect(() => {
    if (!arrived.current && chosen && !tabs) document.getElementById('part-' + chosen)?.firstElementChild?.scrollIntoView()
    arrived.current = true
  }, [chosen, tabs])
  const current = tabs ? (parts.find((p) => p.name === chosen) ?? parts[0])?.name : undefined
  return <Context value={{ parts, current, choose }}>{children}</Context>
}
export function PartTabs() {
  const { parts, current, choose } = use(Context)
  if (!current) return null
  function move(e: KeyboardEvent, i: number) {
    const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: parts.length - 1 }[e.key]
    const next = to == null ? undefined : parts[(to + parts.length) % parts.length]
    if (!next) return
    e.preventDefault()
    choose(next.name)
    document.getElementById('tab-' + next.name)?.focus()
  }
  return (
    <div role="tablist" aria-label={tr('Parts of this page')} className={cn(tabList, 'border-b')}>
      {parts.map(({ name, title }, i) => (
        <button key={name} id={'tab-' + name} type="button" role="tab" aria-selected={name === current} aria-controls={'part-' + name} tabIndex={name === current ? 0 : -1} className={tabLook} onClick={() => choose(name)} onKeyDown={(e) => move(e, i)}>
          {title}
        </button>
      ))}
    </div>
  )
}
export function PagePart({ name, className, children }: { name: string; className?: string; children: ReactNode }) {
  const { current } = use(Context)
  return (
    <div id={'part-' + name} data-part={name} {...(current && { role: 'tabpanel', 'aria-labelledby': 'tab-' + name })} className={cn('min-w-0', className, current && current !== name && 'hidden')}>
      {children}
    </div>
  )
}
/** Whether the parts of the page are tabs now. */
export const useAsTabs = () => !!use(Context).current
