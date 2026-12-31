// The tour of the public demo. Only this is part of every page; the tour itself is a file of its own.
import { createStore } from '@/lib/store'

/** 0 when there is no tour; each start counts up, so that a tour that waits begins again. */
export const touring = createStore(0)
export const startTour = () => touring.set(touring.get() + 1)
/** The address /?tour=1 asks for the tour, once: the parameter leaves it, so that a reload does not begin again. */
export function askedByAddress() {
  const params = new URLSearchParams(location.search)
  if (params.get('tour') !== '1') return
  params.delete('tour')
  const rest = params.toString()
  history.replaceState(history.state, '', location.pathname + (rest && '?' + rest))
  startTour()
}
