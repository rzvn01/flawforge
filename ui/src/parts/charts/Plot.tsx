import { tr } from '@/lang'
import { useRef, useState, type KeyboardEvent, type PointerEvent, type ReactNode } from 'react'
import { usePrinting } from '@/lib/usePrinting'
import { useWidth } from '@/lib/useWidth'
import type { Day } from '@/types'
import { dayAndMonth, num } from '@/words'

const left = 48
const right = 8
const top = 8
const bottom = 22
/** About the width of an A4 page, see src/styles/print.css. */
const onPaper = 830
/** The smallest round number at or above a quarter of n, so that four steps cover n. */
function stepFor(n: number) {
  const quarter = Math.max(1, n) / 4
  const scale = 10 ** Math.floor(Math.log10(quarter))
  return Math.max(1, Math.ceil(quarter / scale) * scale)
}
const short = (n: number) => (n >= 1_000_000 ? `${n / 1_000_000}M` : n >= 10_000 ? `${n / 1000}k` : num(n))

interface Props {
  days: Day[]
  largest: number
  height?: number
  /** What the picture says, for screen readers. */
  label: string
  /** The values of a day, for the box beside the pointer. */
  valuesAt: (day: number) => { name: string; value: number }[]
  /** Draws the data: x takes the number of a day, y a value. */
  children: (x: (day: number) => number, y: (value: number) => number) => ReactNode
}
/** Days along the bottom, round numbers up the side, and the values of one day under the pointer or by arrow keys. */
export function Plot({ days, largest, height: usual = 210, label, valuesAt, children }: Props) {
  const box = useRef<HTMLDivElement>(null)
  const inWindow = useWidth(box)
  const printing = usePrinting()
  const width = printing ? onPaper : inWindow
  const height = printing ? Math.min(usual, 160) : usual
  const [under, setUnder] = useState<number | null>(null)
  if (days.length < 2) return <p className="py-8 text-muted">{tr('The trend will appear after a second daily snapshot.')}</p>

  const last = days.length - 1
  const inside = Math.max(0, width - left - right)
  const step = stepFor(largest)
  const x = (day: number) => left + (inside * day) / last
  const y = (value: number) => height - bottom - (value / (4 * step)) * (height - top - bottom)
  const ticks = Math.min(days.length, Math.max(2, Math.floor(width / 110)))
  const within = (day: number) => Math.max(0, Math.min(last, day))
  function point(e: PointerEvent<HTMLDivElement>) {
    const at = e.clientX - e.currentTarget.getBoundingClientRect().left
    setUnder(within(Math.round(((at - left) / inside) * last)))
  }
  function key(e: KeyboardEvent) {
    const move = { ArrowLeft: -1, ArrowRight: 1 }[e.key]
    if (!move) return
    e.preventDefault()
    setUnder((day) => within((day ?? last) + move))
  }
  const day = under == null ? undefined : days[under]
  const shown = under ?? last
  return (
    // The arrow keys move through the days like the pointer does.
    <div
      ref={box}
      data-slot="plot"
      role="slider"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={last}
      aria-valuenow={shown}
      aria-valuetext={`${dayAndMonth(days[shown] ?? '')}: ${valuesAt(shown).map(({ name, value }) => `${name} ${num(value)}`).join(', ')}`}
      tabIndex={0}
      // The room is there before the picture is, so that Back can scroll to where the page was.
      style={{ minHeight: height }}
      className="relative" onPointerMove={point} onPointerLeave={() => setUnder(null)} onKeyDown={key} onBlur={() => setUnder(null)}>
      {width > 0 && (
        <svg aria-hidden="true" width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="block">
          {[0, 1, 2, 3, 4].map((i) => (
            <g key={i}>
              <line x1={left} x2={width - right} y1={y(step * i)} y2={y(step * i)} className={i ? 'stroke-line' : 'stroke-line-strong'} />
              <text x={left - 8} y={y(step * i) + 4} textAnchor="end" className="fill-muted font-figures text-xs">
                {short(step * i)}
              </text>
            </g>
          ))}
          {children(x, y)}
          {Array.from({ length: ticks }, (_, i) => Math.round((i * last) / (ticks - 1))).map((i) => (
            <text key={i} x={x(i)} y={height - 5} textAnchor={i === 0 ? 'start' : i === last ? 'end' : 'middle'} className="fill-muted font-figures text-xs">
              {dayAndMonth(days[i] ?? '')}
            </text>
          ))}
          {under != null && <line x1={x(under)} x2={x(under)} y1={top} y2={height - bottom} className="stroke-ink" />}
        </svg>
      )}
      {day && under != null && (
        <dl aria-hidden="true" className="pointer-events-none absolute top-1 grid grid-cols-[auto_auto] gap-x-3 rounded-control bg-ink px-3 py-2 text-xs text-pane" style={{ left: Math.max(0, Math.min(x(under) + 10, width - 150)) }}>
          <dt className="col-span-2 font-semibold">{dayAndMonth(day)}</dt>
          {valuesAt(under).map(({ name, value }) => (
            <div key={name} className="contents">
              <dt>{name}</dt>
              <dd className="text-right font-semibold">{num(value)}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  )
}
