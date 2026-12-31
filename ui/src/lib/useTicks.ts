import { useRef } from 'react'

// Shift and click ticks or clears every row between the last box and this one.
let shift = false
document.addEventListener('pointerdown', (e) => (shift = e.shiftKey), true)
document.addEventListener('keydown', (e) => e.key === ' ' && (shift = e.shiftKey), true)

/** After reading again a tick stays where the row is as it was; what was just decided, or decided by somebody else, loses it. */
export function keepTicks<Row extends { id: string }>(ticked: ReadonlySet<string>, before: Row[], now: Row[]): ReadonlySet<string> {
  if (!ticked.size) return ticked
  const was = new Map(before.map((row) => [row.id, row]))
  return new Set(now.filter((row) => ticked.has(row.id) && JSON.stringify(row) === JSON.stringify(was.get(row.id))).map((row) => row.id))
}

/** The rows a tick is about, out of the rows on screen. */
export function useTicks() {
  const last = useRef<string>(undefined)
  return (id: string, onScreen: string[]) => {
    const from = last.current == null ? -1 : onScreen.indexOf(last.current)
    const to = onScreen.indexOf(id)
    last.current = id
    return shift && from >= 0 && to >= 0 ? onScreen.slice(Math.min(from, to), Math.max(from, to) + 1) : [id]
  }
}
