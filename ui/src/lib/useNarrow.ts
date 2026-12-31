import { useSyncExternalStore } from 'react'

// The same width as --breakpoint-desk in app.css.
const query = matchMedia('(width < 1281px)')
const follow = (changed: () => void) => {
  query.addEventListener('change', changed)
  return () => query.removeEventListener('change', changed)
}
/** True where the window has no room for the menu beside the page. */
export const useNarrow = () => useSyncExternalStore(follow, () => query.matches)
