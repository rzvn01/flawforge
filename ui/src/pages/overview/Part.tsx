import { tr } from '@/lang'
import type { ReactNode } from 'react'
import { ErrorText } from '@/parts/ui/form'
import { messageOf } from '@/words'

interface Props {
  name: string
  title: string
  about?: string
  /** The whole list behind the block. */
  href?: string
  /** The same, with words of its own. */
  link?: ReactNode
  children: ReactNode
}
/** A block of Overview: a heading and what stands under it. */
export const Part = ({ name, title, about, href, link, children }: Props) => (
  <section data-slot={name} className="min-w-0 overflow-hidden rounded-control border">
    <div className="border-b bg-raised px-(--edge) py-2.5">
      <div className="flex items-baseline gap-3">
        <h2 className="min-w-0 text-base leading-6 font-semibold wrap-anywhere">{title}</h2>
        {link && <span className="ml-auto shrink-0">{link}</span>}
        {href && <a className="ml-auto shrink-0 text-[13px] text-action underline-offset-3 hover:underline" href={href} aria-label={tr('Show all: {title}', { title })}>{tr('Show all')}</a>}
      </div>
      {about && <p className="text-[13px] text-muted">{about}</p>}
    </div>
    {children}
  </section>
)
export const Nothing = ({ children }: { children: string }) => <p className="px-(--edge) py-8 text-muted">{children}</p>
/** For a block that asks for its own data: the others do not wait for it. */
export const NotYet = ({ error }: { error: Error | null }) => <div className="px-(--edge) py-8">{error ? <ErrorText>{messageOf(error)}</ErrorText> : <p className="text-muted">{tr('Loading…')}</p>}</div>
