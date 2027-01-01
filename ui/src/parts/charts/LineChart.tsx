import { listed } from '@/scanners'
import { tr } from '@/lang'
import type { Day } from '@/types'
import { num } from '@/words'
import { Plot } from './Plot'

export interface Line {
  name: string
  values: number[]
  /** The class with the colour of the stroke. */
  stroke: string
  /** One of two lines is dashed, so that they differ without colour too. */
  dashed?: boolean
}
/** Lines over days on one axis that starts at zero. */
export function LineChart({ days, lines }: { days: Day[]; lines: Line[] }) {
  return (
    <div>
      <ul className="flex gap-x-4 pb-1 text-[13px] text-muted">
        {lines.map((l) => (
          <li key={l.name} className="flex items-center gap-1.5">
            <svg aria-hidden="true" width="18" height="4">
              <line x2="18" y1="2" y2="2" strokeWidth="2" strokeDasharray={l.dashed ? '5 3' : undefined} className={l.stroke} />
            </svg>
            {l.name}
            <b className="font-figures font-semibold text-ink">{num(l.values.at(-1) ?? 0)}</b>
          </li>
        ))}
      </ul>
      <Plot
        days={days}
        height={240}
        largest={Math.max(...lines.flatMap((l) => l.values))}
        label={tr('{x1} by day', { x1: listed(lines.map((l) => l.name)) })}
        valuesAt={(i) => lines.map((l) => ({ name: l.name, value: l.values[i] ?? 0 }))}
      >
        {(x, y) =>
          lines.map((l) => (
            <path key={l.name} d={'M' + l.values.map((n, i) => `${x(i).toFixed(1)},${y(n).toFixed(1)}`).join('L')} fill="none" strokeWidth="2" strokeLinejoin="round" strokeDasharray={l.dashed ? '6 4' : undefined} className={l.stroke} />
          ))
        }
      </Plot>
    </div>
  )
}
