import { cn } from '@/lib/cn'

/** The line of tabs under a heading, for links and for buttons. */
export const tabList = 'flex shrink-0 gap-1 overflow-x-auto px-[calc(var(--edge)-10px)]'
export const tabLook =
  'flex h-9 shrink-0 items-center gap-2 border-b-2 border-transparent px-2.5 whitespace-nowrap text-muted hover:text-ink aria-[current=page]:border-action aria-[current=page]:font-semibold aria-[current=page]:text-ink aria-selected:border-action aria-selected:font-semibold aria-selected:text-ink'
export const TabCount = ({ children, late, title }: { children: string; late?: boolean; title: string }) => (
  <b className={cn('rounded-xs px-1.5 font-figures text-xs font-semibold', late ? 'bg-late-soft text-late' : 'bg-raised text-muted')} title={title}>
    {children}
  </b>
)
