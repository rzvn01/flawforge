import { tr } from '@/lang'
import { cn } from '@/lib/cn'
import { useData } from '@/queries'
import { levelName, num, sum } from '@/words'
import { areas, edges, SeverityGauge, SeverityTextures } from '../SeverityGauge'
import { Plot } from './Plot'

const upTo = (values: number[], severity: number) => sum(values.slice(0, severity + 1))

/** Findings per day, the severities stacked on each other with a gap between them. */
export function SeverityChart({ days = 30, className }: { days?: number; className?: string }) {
  const { history } = useData()
  const last = history.at(-1)
  const series = last ? history.filter((d) => Date.parse(d.date) >= Date.parse(last.date) - (days - 1) * 86400000) : []
  const worst = [4, 3, 2, 1, 0].filter((s) => series.some((d) => d.values[s]))
  const valuesOf = (values: number[] = []) => worst.map((s) => ({ name: levelName(s), value: values[s] ?? 0 }))
  const today = valuesOf(last?.values)
  return (
    <div className={className}>
      <ul className="flex flex-wrap gap-x-4 pb-1 text-[13px] text-muted">
        {today.map(({ name, value }, i) => (
          <li key={name} className="flex items-center gap-1.5">
            <SeverityGauge severity={worst[i] ?? 0} />
            {name}
            <b className="font-figures font-semibold text-ink">{num(value)}</b>
          </li>
        ))}
      </ul>
      <Plot
        days={series.map((d) => d.date)}
        largest={Math.max(...series.map((d) => sum(d.values)))}
        label={tr('Findings by severity, stacked by day')}
        valuesAt={(i) => valuesOf(series[i]?.values)}
      >
        {(x, y) => {
          const edge = (severity: number) => series.map((d, i) => `${x(i).toFixed(1)},${y(upTo(d.values, severity)).toFixed(1)}`)
          return (
            <>
              <SeverityTextures />
              {worst.map((s) => {
                const top = 'M' + edge(s).join('L')
                const area = `${top}L${edge(s - 1).reverse().join('L')}Z`
                // The gap between the layers is drawn in the colour of the page.
                return (
                  <g key={s} strokeWidth="2" strokeLinejoin="round">
                    <path data-slot="area" d={area} className={cn(areas[s], 'stroke-pane')} />
                    {s < 4 && <path data-slot="texture" d={area} fill={`url(#texture-${s})`} />}
                    {s < 3 && <path data-slot="edge" d={top} fill="none" strokeWidth="1.5" className={edges[s]} />}
                  </g>
                )
              })}
            </>
          )
        }}
      </Plot>
    </div>
  )
}
