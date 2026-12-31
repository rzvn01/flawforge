import { useEffect, type ReactNode } from 'react'
import { linkTo, type PageName, type Params } from '@/address'
import { pathEnd, useLayout } from '@/layout'
import { cn } from '@/lib/cn'

interface Props {
  title: string
  about?: ReactNode
  /** The list this page belongs to, as a link back in front of the title. */
  from?: { page: PageName; name: string; params?: Params }
  children?: ReactNode
}
export function PageHeader({ title, about, from, children }: Props) {
  const inPath = useLayout() === 'dashboard'
  const end = from && title
  useEffect(() => {
    pathEnd.set(end ?? '')
    return () => pathEnd.set('')
  }, [end])
  return (
    <header className="flex shrink-0 flex-wrap items-center justify-between gap-x-6 gap-y-2 px-(--edge) py-4">
      <div className="min-w-0">
        {/* The keyboard is here after another page has arrived. */}
        <h1 tabIndex={-1} className={cn('outline-none wrap-anywhere text-xl leading-7 font-semibold tracking-[-0.02em]', inPath && !from && 'sr-only')}>
          {from && (
            <span data-slot="from">
              <a className="text-muted underline decoration-line-strong underline-offset-4 hover:text-action" href={linkTo(from.page, from.params)}>{from.name}</a>
              <span className="mx-1.5 font-normal text-faint" aria-hidden="true">/</span>
            </span>
          )}
          {title}
        </h1>
        {about && <p className="mt-0.5 max-w-[130ch] wrap-anywhere text-muted">{about}</p>}
      </div>
      {children && <div className="flex flex-wrap gap-2">{children}</div>}
    </header>
  )
}
