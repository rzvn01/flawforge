import { tr } from '@/lang'
import { cn } from '@/lib/cn'
import { num, share } from '@/words'

interface Props {
  name: string
  value: string
  note: string
  /** What the number lacks. */
  lacks?: string
  /** With an address the figure opens what it counts. */
  href?: string
  late?: boolean
  /** A share of a whole, as a thin line under the number. */
  part?: number
  whole?: number
  what?: string
}
/** One number that matters, with its name above and what it means below. */
export function Figure({ name, value, note, lacks, href, late, part = 0, whole, what = '' }: Props) {
  const Part = href ? 'a' : 'div'
  return (
    <Part data-slot="figure" href={href} className={cn('grid min-w-0 content-start gap-0.5 px-(--edge) py-3', href && 'hover:bg-hover')}>
      <span className="text-[13px] text-muted">{name}</span>
      <b className={cn('text-[26px] leading-9 font-normal tracking-[-0.03em] proportional-nums', late && 'text-late')}>{value}</b>
      <small className="text-[13px] leading-4.5 text-muted">{note}</small>
      {lacks && <small data-slot="lacks" className="text-[13px] leading-4.5 text-warn">{lacks}</small>}
      {!!whole && (
        <span role="img" aria-label={`${share(part, whole)} ${what}`} title={tr('{part} {what}: {part3} of {whole}', { part: share(part, whole), what, part3: num(part), whole: num(whole) })} data-slot="meter" className="mt-1.5 block h-1 rounded-full bg-line">
          <i className="block h-full rounded-full bg-muted" style={{ width: `${(part / whole) * 100}%` }} />
        </span>
      )}
    </Part>
  )
}
export const figureRow = 'grid min-w-0 grid-cols-2 border-t desk:[&>*+*]:border-l'
