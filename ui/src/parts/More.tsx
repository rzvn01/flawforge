import { ChevronRight } from 'lucide-react'
import { useEffect, useRef, type ReactNode } from 'react'
import { cn } from '@/lib/cn'
import { useAsTabs } from './PageParts'

/** A line that opens to more. `open` opens it once, for example when there are comments. */
export function More({ id, title, open, children }: { id: string; title: ReactNode; open?: boolean; children: ReactNode }) {
  const box = useRef<HTMLDetailsElement>(null)
  // Behind a tab nothing else is on screen, so it would be one click for nothing.
  const inTab = useAsTabs()
  useEffect(() => {
    const line = box.current
    if (!line || !(open || inTab)) return
    line.open = true
    // Without tabs, and on paper, it is as it would have been.
    return () => {
      if (!open) line.open = false
    }
  }, [open, inTab])
  return (
    <details id={id} ref={box} className="group/more border-t">
      <summary className="flex h-9 items-center gap-2 font-medium hover:text-action">
        <ChevronRight className="size-4 shrink-0 text-faint transition-transform group-open/more:rotate-90" />
        {title}
      </summary>
      <div className={cn('overflow-auto pb-3 pl-6', !inTab && 'max-h-80')}>{children}</div>
    </details>
  )
}
export const Quiet = ({ children }: { children: string }) => <p className="text-[13px] text-muted">{children}</p>
