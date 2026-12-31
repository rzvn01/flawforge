import type { Look } from '@/types'

const rows = [
  { name: 58, about: 40, tone: 'fill-critical', kev: true, late: true },
  { name: 52, about: 54, tone: 'fill-high', late: true },
  { name: 60, about: 34, tone: 'fill-medium' },
  { name: 50, about: 46, tone: 'fill-low' },
  { name: 56, about: 38, tone: 'fill-unknown' },
]
/** The severities as shapes: a square, a triangle, a circle, a bar and a ring, as in src/styles/looks.css. */
const shapes = ['M-3.5,-3.5h7v7h-7Z', 'M0,-4L4,3.5H-4Z', 'M-3.5,0a3.5,3.5 0 1 0 7,0a3.5,3.5 0 1 0 -7,0', 'M-4,-1.5h8v3h-8Z', 'M-3.5,0a3.5,3.5 0 1 0 7,0a3.5,3.5 0 1 0 -7,0M-1.5,0a1.5,1.5 0 1 1 3,0a1.5,1.5 0 1 1 -3,0']

/** A list of vulnerabilities in small, drawn with the colours, lines and marks that the look really has. */
export function LookPicture({ look, theme, density, layout }: Pick<Look, 'look' | 'density' | 'layout'> & { theme: 'light' | 'dark' }) {
  const high = density === 'comfortable' ? 21 : 16
  const top = 44
  const bench = layout === 'workbench'
  // Where the page begins and ends beside the menu and the open finding.
  const left = layout === 'dashboard' ? 0 : bench ? 14 : 50
  const right = bench ? 176 : 264
  /** The columns of the list: name, what it is about, severity, due. Beside a finding there is no room for all. */
  const columns = bench ? [22, 82, 132] : layout === 'dashboard' ? [10, 104, 164, 226] : [60, 134, 180, 226]
  const [name = 0, about = 0, tone = 0, due = 0] = bench ? [columns[0], 0, ...columns.slice(1)] : columns
  const filled = look === 'contrast' || look === 'quiet'
  return (
    <svg viewBox="0 0 264 132" data-look={look} data-theme={theme} data-accent={document.documentElement.dataset.accent} aria-hidden="true" className="block w-full">
      <rect width="264" height="132" className="fill-pane" />
      {layout === 'dashboard' ? (
        <>
          <rect width="264" height="21" className="fill-menu" />
          <path d="M0,21.5H264" className="stroke-line" />
          <path d="M8,7.5h9M8,10.5h9M8,13.5h9" className="stroke-muted" />
          <rect x="22" y="6" width="9" height="9" rx="2" fill="#1f2a36" />
          <rect x="36" y="8.5" width="40" height="4" rx="1" className="fill-ink" />
          <rect x="112.5" y="5.5" width="84" height="10" rx="2" className="fill-pane stroke-line-strong" />
        </>
      ) : (
        <>
          <rect width={left} height="132" className="fill-menu" />
          <path d={`M${left}.5,0V132`} className="stroke-line" />
          <rect x={bench ? 3 : 8} y="8" width="9" height="9" rx="2" fill="#1f2a36" />
          {!bench && <rect x="20" y="10.5" width="22" height="4" rx="1" className="fill-ink" />}
          <rect x={bench ? 2 : 4} y="24" width={left - (bench ? 4 : 8)} height="12" rx="2" className="fill-action-soft" />
          <rect x={bench ? 5 : 8} y="28" width={bench ? 4 : 26} height="4" rx="1" className="fill-action" />
          {[43, 55, 67].map((y, i) => (
            <rect key={y} x={bench ? 5 : 8} y={y} width={bench ? 4 : [22, 28, 18][i]} height="4" rx="1" className="fill-muted" />
          ))}
        </>
      )}
      {/* The page: heading, button and list. Below the bar of the dashboard layout it stands lower. */}
      <g transform={layout === 'dashboard' ? 'translate(0 16)' : undefined}>
        <rect x={name} y="10" width="62" height="6" rx="1" className="fill-ink" />
        {!bench && (look === 'blue' ? <rect x="222.5" y="7.5" width="32" height="12" rx="2" className="fill-pane stroke-action" /> : <rect x="222" y="7" width="33" height="13" rx="2" className="fill-action" />)}
        {look === 'blue' && <rect x={left + 1} y="28" width={right - left - 1} height="16" className="fill-raised" />}
        <path d={`M${left + 1},27.5H${right}`} className="stroke-line" />
        {columns.map((x, i) => (
          <rect key={x} x={x} y="34" width={[20, 26, 24, 16][i]} height="4" rx="1" className={look === 'quiet' ? 'fill-muted' : 'fill-ink'} />
        ))}
        <path d={`M${left + 1},${top}.5H${right}`} className={look === 'contrast' ? 'stroke-ink' : look === 'quiet' ? 'stroke-line-strong' : 'stroke-line'} />
        {rows.slice(0, Math.floor((132 - top) / high)).map((r, i) => {
          const y = top + i * high
          const middle = y + high / 2 + 0.5
          return (
            <g key={r.tone}>
              {bench && i === 1 && <rect x={left + 1} y={y + 1} width={right - left - 1} height={high - 1} className="fill-action-soft" />}
              {look === 'quiet' ? i % 2 === 1 && !bench && <rect x={left + 1} y={y} width={right - left - 1} height={high} className="fill-raised" /> : <path d={`M${left + 1},${y + high}.5H${right}`} className="stroke-line" />}
              <rect x={name} y={middle - 2} width={r.kev ? 44 : bench ? r.name - 10 : r.name} height="4" rx="1" className="fill-ink" />
              {look === 'contrast' && <path d={`M${name},${middle + 4}h${r.kev ? 44 : bench ? r.name - 10 : r.name}`} className="stroke-ink" />}
              {r.kev && !bench && <rect x={name + 48.5} y={middle - 3.5} width="14" height="7" rx="1" className={filled ? 'fill-ink stroke-ink' : 'fill-pane stroke-line-strong'} />}
              {about > 0 && <rect x={about} y={middle - 2} width={Math.min(34, r.about)} height="4" rx="1" className="fill-muted" />}
              {look === 'contrast' ? <path d={shapes[i]} fillRule="evenodd" transform={`translate(${tone + 4} ${middle})`} className={r.tone} /> : <circle cx={tone + 4} cy={middle} r="3" className={r.tone} />}
              <rect x={tone + 11} y={middle - 2} width="22" height="4" rx="1" className="fill-ink" />
              <rect x={due} y={middle - 2} width="28" height="4" rx="1" className={r.late ? 'fill-late' : 'fill-ink'} />
            </g>
          )
        })}
        {look === 'blue' && <path d={columns.slice(1).filter(Boolean).map((x) => `M${x - 6.5},28V132`).join('')} className="stroke-line" />}
      </g>
      {/* The open finding, with its keys at the bottom. */}
      {bench && (
        <>
          <rect x={right} width={264 - right} height="132" className="fill-pane" />
          <path d={`M${right}.5,0V132`} className="stroke-line-strong" />
          <rect x={right + 8} y="10" width="44" height="6" rx="1" className="fill-ink" />
          {[24, 32, 48, 58, 68, 78, 88].map((y, i) => (
            <rect key={y} x={right + 8} y={y} width={[58, 40, 70, 64, 70, 60, 66][i]} height="4" rx="1" className={i < 2 ? 'fill-muted' : 'fill-ink'} />
          ))}
          <rect x={right + 1} y="108" width={263 - right} height="24" className="fill-raised" />
          {[0, 15, 30, 45, 60].map((x) => (
            <rect key={x} x={right + 8.5 + x} y="115.5" width="10" height="10" rx="1.5" className="fill-pane stroke-line-strong" />
          ))}
        </>
      )}
    </svg>
  )
}
