import type { ComponentProps } from 'react'
import { cn } from '@/lib/cn'

/** What matters less is paler, so that a large area of it is not the strongest thing in a chart. The edge has the full colour. */
export const areas = ['fill-area-unknown', 'fill-area-low', 'fill-area-medium', 'fill-high', 'fill-critical']
export const edges = ['stroke-unknown', 'stroke-low', 'stroke-medium', 'stroke-high', 'stroke-critical']

/** Stripes and dots over the colours of the severities, for looks and printers where colours are not enough. Critical is plain. */
export const SeverityTextures = () => (
  <defs>
    {textures.map((d, severity) => (
      <pattern key={d} id={'texture-' + severity} width="6" height="6" patternUnits="userSpaceOnUse">
        <path d={d} fill="none" strokeWidth="1.5" className={severity < 3 ? edges[severity] : 'stroke-pane'} />
      </pattern>
    ))}
  </defs>
)
/** Unknown is a grid, low has lying lines, medium upright ones, and high leaning ones. */
const textures = ['M0,3H6M3,0V6', 'M0,3H6', 'M3,0V6', 'M-1,1L1,-1M0,6L6,0M5,7L7,5']

/** The colour of a severity in a chart, beside its name. */
export function SeverityGauge({ severity, className, ...rest }: { severity: number } & ComponentProps<'svg'>) {
  return (
    <svg viewBox="0 0 10 10" width="10" height="10" aria-hidden="true" {...rest} className={cn('inline-block shrink-0', className)}>
      <rect x="0.5" y="0.5" width="9" height="9" rx="1.5" className={cn(areas[severity], edges[severity])} />
      {severity < 4 && <rect data-slot="texture" x="1" y="1" width="8" height="8" fill={`url(#texture-${severity})`} />}
    </svg>
  )
}
