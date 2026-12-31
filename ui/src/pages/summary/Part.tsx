import type { ReactNode } from 'react'
import { cn } from '@/lib/cn'

interface Props {
  name: string
  title: string
  about?: string
  /** It stands on the right of another part where there is room. */
  beside?: boolean
  children: ReactNode
}
/** A part of the report. Paper does not break inside it. */
export const Part = ({ name, title, about, beside, children }: Props) => (
  <section data-slot={name} className={cn('min-w-0 break-inside-avoid border-t pb-3', beside && 'desk:border-l print:border-l')}>
    <div className="px-(--edge) pt-3 pb-2">
      <h3 className="text-base leading-6 font-semibold">{title}</h3>
      {about && <p className="text-[13px] text-muted">{about}</p>}
    </div>
    {children}
  </section>
)
export const PartsTitle = ({ children }: { children: string }) => <h2 className="border-t bg-raised px-(--edge) py-2 text-base leading-6 font-semibold break-after-avoid">{children}</h2>
