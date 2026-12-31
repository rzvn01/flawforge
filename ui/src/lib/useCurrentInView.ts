import { useEffect, useRef } from 'react'

function showCurrent(line: HTMLElement | null) {
  const entry = line?.querySelector('[aria-current=page], [aria-selected=true]')
  if (!line || !entry) return
  const [at, room] = [entry.getBoundingClientRect(), line.getBoundingClientRect()]
  if (at.left < room.left || at.right > room.right) line.scrollLeft += at.left - room.left - (room.width - at.width) / 2
}
/** On a phone the menu and the tabs are wider than the screen: the current entry is scrolled into view. */
export function useCurrentInView<Line extends HTMLElement>(current: string) {
  const line = useRef<Line>(null)
  useEffect(() => {
    showCurrent(line.current)
    // At the start the entries get wider once their font is there.
    void document.fonts.ready.then(() => showCurrent(line.current))
  }, [current])
  return line
}
